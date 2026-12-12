//! The Linux process host: a static or dynamic Linux executable (`ET_EXEC` or
//! `ET_DYN`, with optional `PT_INTERP` dynamic linker) launched through the
//! program service, as a wasm program is, run natively through the
//! platform's [`helios_hal::native`] capability.
//!
//! Each thread of a Linux process runs on its own executor task with its own
//! [`UserContext`] and [`Process`] handle, sharing one [`UserSpace`] and one
//! underlying process state (descriptor table, futex queues, program break
//! and process attributes). Tasks spawned by `clone` / `clone3` enter the
//! instance's global home-node queue (`InstanceSpawner::try_spawn_detached`),
//! so online processors steal and execute threads of one process concurrently
//! across SMP. Its exit status, or the signal that ended it, reaches the
//! parent through the child's exit channel once every thread of the group has
//! exited and dropped its handles.
//!
//! # Concurrency
//!
//! - User slices and address-space mutations synchronize inside [`UserSpace`],
//!   which shoots down stale translations across active processors before
//!   reclaiming physical frames; multi-step VM compositions serialize on the
//!   process's shared address-space lock in `helios-linux`.
//! - Process-wide state in [`LinuxShared`] uses lock-free atomics for summed
//!   processor ticks, fatal-error latch and live spawned-task count, plus a
//!   bounded non-awaiting `spin::Mutex` for wall-clock offset updates.
//! - Each thread task checks instance condemnation, thread-group exit and
//!   process signals before every user slice and again after arming its
//!   `NotifyWaiter`s around every suspended system call, so `exit_group`, a
//!   fatal fault, OOM, a signal or a kill wakes every parked sibling at once
//!   and stops running slices at the next timer preemption.

use super::*;
use crate::{
    ComponentFsNodeKind, DiagnosticsControlCap, GpuOpenCap, Ipv4Cidr as KernelIpv4Cidr,
    Ipv4Route as KernelIpv4Route, LinkSourceCap, MulticastCap, NetworkAdminCap,
    NetworkControlError, NetworkPortId, PrivilegedBindCap, SetWallClockCap, SymlinkCreateCap,
    SymlinkReadCap, TcpCap, TerminalAuthorityRights, TerminalInputCap, TerminalOutputCap,
    TraceReadCap, TtyControlCap, UdpCap,
};
use core::num::NonZeroU32;
use core::ops::ControlFlow;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use helios_hal::fs::{FileSystem, FsError, Landed, NodeKind, RenameMode, WritePosition};
use helios_hal::native::{
    FaultKind, NativeError, NativeExecution, NativeUnavailable, RegionKind, SharedDeviceMapping,
    Stop, UserContext, UserFault, UserSpace,
};
use helios_hal::pmm::PhysFrame;
use helios_hal::vmm::{PageFlags, VirtAddr, VirtRange};
use helios_linux::abi::{self, Abi};
use helios_linux::elf::{self, Image};
use helios_linux::syscall::{
    self, AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW, AccessCheck, Call,
    DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE, Denied, Descriptors, DirListEntry, Drm,
    DrmBlobCreateRequest, DrmBlobCreateResponse, DrmContextInitParam, DrmDeviceMap, DrmError,
    DrmExecbufferRequest, DrmFdKind, DrmPollState, DrmResourceInfo, DrmSyncFileInfo,
    DrmVersionInfo, EpollData, ExecError, ExecSpec, Exit, FileAccess, FileStat, Filesystem,
    LinkOptions, MapError, MemoryFault, MemoryTotals, OpenOutcome, OpenRequest, Process,
    ProcessSignals, READY_ERR, READY_HUP, READY_IN, READY_OUT, Region, Resource, Resources,
    SignalDelivery, SpawnError, SpawnedProcess, SpawnedThread, Start, StdinTryRead, Stdio, Stream,
    SyscallOutcome, SyscallRestart, System, Termios, TermiosAction, Thread, TimeUpdate, Tty,
    TtyError, TtyStream, UserMemory, VirtualMemory, Winsize, WriteError,
};
use helios_sync::{TryRead, TryWrite};

/// The ELF identification bytes every ELF file starts with (System V gABI,
/// `e_ident[EI_MAG0..EI_MAG3]`).
const ELF_MAGIC: &[u8] = b"\x7fELF";

/// Whether `bytes` are an ELF file, which only the Linux host runs.
pub(super) fn is_linux_elf(bytes: &[u8]) -> bool {
    bytes.starts_with(ELF_MAGIC)
}

/// Backing source for a validated Linux ELF image or `PT_INTERP` dynamic
/// linker.
enum ElfSource {
    /// Raw in-memory ELF bytes (used for tests and fallback byte launches).
    Memory(Bytes),
    /// Demand-paged ELF file backed by a validated container file handle and
    /// bounded header metadata; `PT_LOAD` pages fault lazily through
    /// [`crate::FilePageCache`] without copying the binary into heap memory.
    File {
        headers: elf::ParsedImage,
        file: FsDescriptor,
        file_size: u64,
    },
}

/// A validated Linux executable (`ET_EXEC` or `ET_DYN`), optionally paired
/// with its resolved `PT_INTERP` dynamic linker image, ready to map into a new
/// process.
pub(super) struct LinuxExecutable {
    image: ElfSource,
    interpreter: Option<ElfSource>,
    path: Option<String>,
    abi: Abi,
    secure: bool,
}

impl LinuxExecutable {
    pub(super) fn set_secure(&mut self, secure: bool) {
        self.secure = secure;
    }

    #[cfg(test)]
    pub(super) fn is_secure(&self) -> bool {
        self.secure
    }

    /// Validates `image` for this platform. Refused when the platform has
    /// no native execution or its processor lacks a protection the
    /// isolation contract requires, when no Linux ABI is decoded for its
    /// instruction set, or when the image is not one the loader maps.
    pub(super) fn load<CpuImpl: Cpu>(
        cpu: &CpuImpl,
        image: Bytes,
    ) -> Result<Self, ProgramExecError> {
        let native = cpu.native().map_err(native_unavailable)?;
        let abi = Abi::for_instruction_set(native.instruction_set()).ok_or(ProgramExecError {
            kind: ProgramExecErrorKind::Unavailable,
            detail: ProgramExecErrorDetail::LinuxAbiUnsupported,
        })?;
        Image::parse(&image, abi, user_end(native)).map_err(image_error)?;
        Ok(Self {
            image: ElfSource::Memory(image),
            interpreter: None,
            path: None,
            abi,
            secure: false,
        })
    }

    /// Validates `image` and, when it declares `PT_INTERP`, resolves and
    /// validates the interpreter strictly inside `container`'s filesystem
    /// under `READ | EXECUTE` authority and `creds`.
    pub(super) async fn load_in_container<CpuImpl: Cpu, StorageImpl: crate::Storage>(
        cpu: &CpuImpl,
        container: &crate::LinuxContainer<StorageImpl>,
        base_dir: &str,
        image: Bytes,
        exec_path: Option<String>,
        creds: &syscall::Credentials,
    ) -> Result<Self, ProgramExecError> {
        let mut loaded = Self::load(cpu, image)?;
        loaded.path = exec_path;
        let interp_path = loaded.interpreter_path(cpu)?;
        if let Some(interp_path) = interp_path {
            let native = cpu.native().map_err(native_unavailable)?;
            let limit = user_end(native);
            let (interp_file, interp_size, interp_head) = open_interpreter_in_container(
                container.filesystem(),
                base_dir,
                &interp_path,
                creds,
            )
            .await
            .map_err(map_fs_op_error_to_program)?;
            let interp_headers = parse_elf_file_headers(
                container.filesystem(),
                &interp_file,
                interp_size,
                &interp_head,
                loaded.abi,
                limit,
                true,
            )
            .await?;
            loaded.interpreter = Some(ElfSource::File {
                headers: interp_headers,
                file: interp_file,
                file_size: interp_size,
            });
        }
        Ok(loaded)
    }

    /// Validates a file-backed ELF image using bounded header reads (without
    /// copying the entire binary into heap memory) and, when it declares
    /// `PT_INTERP`, opens and validates the interpreter the same way strictly
    /// inside `container`'s filesystem under `READ | EXECUTE` authority.
    #[expect(
        clippy::too_many_arguments,
        reason = "validates an opened container executable with CPU, container, base_dir, file descriptor, size, initial header bytes, path, and credentials"
    )]
    pub(super) async fn load_file_in_container<CpuImpl: Cpu, StorageImpl: crate::Storage>(
        cpu: &CpuImpl,
        container: &crate::LinuxContainer<StorageImpl>,
        base_dir: &str,
        file: FsDescriptor,
        file_size: u64,
        head: Bytes,
        exec_path: Option<String>,
        creds: &syscall::Credentials,
    ) -> Result<Self, ProgramExecError> {
        let native = cpu.native().map_err(native_unavailable)?;
        let abi = Abi::for_instruction_set(native.instruction_set()).ok_or(ProgramExecError {
            kind: ProgramExecErrorKind::Unavailable,
            detail: ProgramExecErrorDetail::LinuxAbiUnsupported,
        })?;
        let limit = user_end(native);
        let headers = parse_elf_file_headers(
            container.filesystem(),
            &file,
            file_size,
            &head,
            abi,
            limit,
            false,
        )
        .await?;
        let interpreter = if let Some(interp_path) = headers.interpreter() {
            let (interp_file, interp_size, interp_head) =
                open_interpreter_in_container(container.filesystem(), base_dir, interp_path, creds)
                    .await
                    .map_err(map_fs_op_error_to_program)?;
            let interp_headers = parse_elf_file_headers(
                container.filesystem(),
                &interp_file,
                interp_size,
                &interp_head,
                abi,
                limit,
                true,
            )
            .await?;
            Some(ElfSource::File {
                headers: interp_headers,
                file: interp_file,
                file_size: interp_size,
            })
        } else {
            None
        };
        Ok(Self {
            image: ElfSource::File {
                headers,
                file,
                file_size,
            },
            interpreter,
            path: exec_path,
            abi,
            secure: false,
        })
    }

    fn interpreter_path<CpuImpl: Cpu>(
        &self,
        cpu: &CpuImpl,
    ) -> Result<Option<String>, ProgramExecError> {
        match &self.image {
            ElfSource::Memory(bytes) => {
                let native = cpu.native().map_err(native_unavailable)?;
                let parsed =
                    Image::parse(bytes, self.abi, user_end(native)).map_err(image_error)?;
                Ok(parsed.interpreter().map(str::to_owned))
            }
            ElfSource::File { headers, .. } => Ok(headers.interpreter().map(str::to_owned)),
        }
    }
}

/// Validates an opened ELF64 file from only its bounded header (64 bytes),
/// program-header table (`<= 64 KiB`), and optional `PT_INTERP` path
/// (`<= 4 KiB`), never reading the rest of the executable into heap memory.
async fn parse_elf_file_headers<StorageImpl: crate::Storage>(
    container_fs: &crate::ContainerFilesystem<StorageImpl>,
    file: &FsDescriptor,
    file_size: u64,
    head: &[u8],
    abi: Abi,
    user_end: u64,
    as_interpreter: bool,
) -> Result<elf::ParsedImage, ProgramExecError> {
    if !is_linux_elf(head) {
        return Err(ProgramExecError {
            kind: ProgramExecErrorKind::InvalidBinary,
            detail: ProgramExecErrorDetail::LinuxImageInvalid(crate::LinuxImageRefusal::Malformed),
        });
    }
    let header_info = elf::HeaderInfo::parse(head, file_size, abi).map_err(image_error)?;
    let phdr_end = header_info
        .phoff
        .saturating_add(header_info.phdr_bytes_len as u64);
    let phdr_owned: Bytes;
    let phdr_slice: &[u8] = if phdr_end <= head.len() as u64 {
        &head[header_info.phoff as usize..phdr_end as usize]
    } else {
        phdr_owned = container_fs
            .read_descriptor_at(file, header_info.phoff, header_info.phdr_bytes_len)
            .await
            .map_err(map_fs_op_error_to_program)?;
        &phdr_owned
    };
    let (mut parsed, interp_range) =
        elf::ParsedImage::parse_headers(header_info, phdr_slice, file_size, user_end)
            .map_err(image_error)?;
    if let Some((interp_off, interp_len)) = interp_range {
        if as_interpreter {
            return Err(image_error(elf::Error::InvalidInterpreter));
        }
        let interp_end = interp_off.saturating_add(interp_len as u64);
        let interp_owned: Bytes;
        let interp_slice: &[u8] = if interp_end <= head.len() as u64 {
            &head[interp_off as usize..interp_end as usize]
        } else {
            interp_owned = container_fs
                .read_descriptor_at(file, interp_off, interp_len)
                .await
                .map_err(map_fs_op_error_to_program)?;
            &interp_owned
        };
        parsed
            .set_interpreter_bytes(interp_slice)
            .map_err(image_error)?;
    }
    Ok(parsed)
}

/// Resolves and opens an ELF `PT_INTERP` dynamic linker strictly inside
/// `container_fs` under `READ | EXECUTE` mount authority and `creds`
/// (enforcing private-mount `MAY_EXEC` DAC/ACL checks and clamping symlinks
/// and `..` to the container root), returning only its open descriptor, size,
/// and initial 4 KiB header chunk.
async fn open_interpreter_in_container<StorageImpl: crate::Storage>(
    container_fs: &crate::ContainerFilesystem<StorageImpl>,
    base_dir: &str,
    interp_path: &str,
    creds: &syscall::Credentials,
) -> Result<(FsDescriptor, u64, Bytes), syscall::FsOpError> {
    let (_, descriptor, file_size, head) = container_fs
        .open_executable_at(base_dir, interp_path, creds)
        .await?;
    Ok((descriptor, file_size, head))
}

pub(super) fn map_fs_op_error_to_program(error: syscall::FsOpError) -> ProgramExecError {
    let fs_err = match error {
        syscall::FsOpError::Fs(err) => err,
        syscall::FsOpError::PermissionDenied => FsError::NotPermitted,
        syscall::FsOpError::NoDevice
        | syscall::FsOpError::NoData
        | syscall::FsOpError::Range
        | syscall::FsOpError::ArgTooBig
        | syscall::FsOpError::TooManyFiles => FsError::Io,
    };
    ProgramExecError::from_source_read_error(fs_err)
}

fn native_unavailable(reason: NativeUnavailable) -> ProgramExecError {
    ProgramExecError {
        kind: ProgramExecErrorKind::Unavailable,
        detail: ProgramExecErrorDetail::NativeExecutionUnavailable(reason),
    }
}

fn user_end<Native: NativeExecution>(native: &Native) -> u64 {
    native.user_range().end().raw() as u64
}

/// What a Linux process's [`ProcessAuthority`] lets its system calls
/// reach, derived once from the authority its parent granted. Each
/// resource a later system call reaches (files, sockets, clocks,
/// processes, devices) derives its capability here the way the matching
/// WASIX import does, and a missing one is refused with Linux's errno.
/// User and group IDs are values a process reports and take no part here.
struct LinuxGrants {
    terminal_input: Option<TerminalInputCap>,
    terminal_output: Option<TerminalOutputCap>,
    tty_control: Option<TtyControlCap>,
    /// What WASIX's `clock_time_set` derives, for `clock_settime`.
    set_wall_clock: Option<SetWallClockCap>,
    link_source: Option<LinkSourceCap>,
    symlink_create: Option<SymlinkCreateCap>,
    symlink_read: Option<SymlinkReadCap>,
    tcp: Option<TcpCap>,
    udp: Option<UdpCap>,
    privileged_bind: Option<PrivilegedBindCap>,
    multicast: Option<MulticastCap>,
    network_admin: Option<NetworkAdminCap>,
    trace_read: Option<TraceReadCap>,
    diagnostics_control: Option<DiagnosticsControlCap>,
    gpu_open: Option<GpuOpenCap>,
}

impl LinuxGrants {
    fn derive(authority: &ProcessAuthority) -> Self {
        Self {
            terminal_input: authority.derive_terminal_input_cap().ok(),
            terminal_output: authority.derive_terminal_output_cap().ok(),
            tty_control: authority.derive_tty_control_cap().ok(),
            set_wall_clock: authority.derive_set_wall_clock_cap().ok(),
            link_source: authority.derive_link_source_cap().ok(),
            symlink_create: authority.derive_symlink_create_cap().ok(),
            symlink_read: authority.derive_symlink_read_cap().ok(),
            tcp: authority.derive_tcp_cap().ok(),
            udp: authority.derive_udp_cap().ok(),
            privileged_bind: authority.derive_privileged_bind_cap().ok(),
            multicast: authority.derive_multicast_cap().ok(),
            network_admin: authority.derive_network_admin_cap().ok(),
            trace_read: authority.derive_trace_read_cap().ok(),
            diagnostics_control: authority.derive_diagnostics_control_cap().ok(),
            gpu_open: authority.derive_gpu_open_cap().ok(),
        }
    }
}

/// Process-wide terminal state aligned with [`WasixTtyState`]: whether each
/// standard stream is attached to a terminal, plus the active `termios` and
/// window size.
#[derive(Clone)]
struct LinuxTtyState {
    stdin_tty: bool,
    stdout_tty: bool,
    stderr_tty: bool,
    termios: Termios,
    winsize: Winsize,
    controlling_pty: Option<helios_unix::PtySlave>,
}

impl LinuxTtyState {
    fn new(
        authority: &ProcessAuthority,
        output_mode: &OutputMode,
        instance_id: crate::InstanceId,
    ) -> Self {
        let rights = authority.terminal_rights();
        let stdin_tty = matches!(
            output_mode.stdin_route(),
            crate::ComponentInputRoute::Serial
        ) && rights.contains(TerminalAuthorityRights::INPUT);
        let stdout_tty = matches!(
            output_mode.sink(crate::ComponentOutputStreamKind::Stdout, instance_id),
            crate::ComponentOutputSink::Local(crate::LocalOutputSink::Serial(_))
        ) && rights.contains(TerminalAuthorityRights::OUTPUT);
        let stderr_tty = matches!(
            output_mode.sink(crate::ComponentOutputStreamKind::Stderr, instance_id),
            crate::ComponentOutputSink::Local(crate::LocalOutputSink::Serial(_))
        ) && rights.contains(TerminalAuthorityRights::OUTPUT);
        Self {
            stdin_tty,
            stdout_tty,
            stderr_tty,
            termios: Termios::from_flags(stdin_tty, stdin_tty, true),
            winsize: Winsize::DEFAULT,
            controlling_pty: None,
        }
    }

    fn is_tty(&self, stream: TtyStream) -> bool {
        match stream {
            TtyStream::Stdin => self.stdin_tty,
            TtyStream::Stdout => self.stdout_tty,
            TtyStream::Stderr => self.stderr_tty,
        }
    }
}

fn image_error(error: elf::Error) -> ProgramExecError {
    let refusal = match error {
        elf::Error::Parse(_) => crate::LinuxImageRefusal::Malformed,
        elf::Error::UnsupportedImage => crate::LinuxImageRefusal::Unsupported,
        elf::Error::InvalidInterpreter => crate::LinuxImageRefusal::Interpreter,
        elf::Error::InvalidSegment | elf::Error::Overlap => crate::LinuxImageRefusal::Segment,
        elf::Error::InvalidEntry => crate::LinuxImageRefusal::Entry,
    };
    ProgramExecError {
        kind: ProgramExecErrorKind::InvalidBinary,
        detail: ProgramExecErrorDetail::LinuxImageInvalid(refusal),
    }
}

fn native_error(error: NativeError) -> ProgramExecError {
    match error {
        NativeError::OutOfMemory => ProgramExecError {
            kind: ProgramExecErrorKind::OutOfMemory,
            detail: ProgramExecErrorDetail::NativeMemoryExhausted,
        },
        // The image was validated and the stack built inside the user
        // range, so any other refusal is a kernel defect.
        error => panic!("mapping a validated Linux image was refused: {error}"),
    }
}

/// Container-scoped `AF_UNIX` named/abstract socket registry for native Linux processes.
pub(super) type LinuxUnixSocketRegistry<Net, VsockImpl = crate::NoVsock> =
    helios_unix::UnixSocketRegistry<
        crate::UnixNetwork<Net, VsockImpl>,
        FsDescriptor,
        EpollUserData,
        crate::FsWatcher,
    >;

/// The objects a Linux process's descriptors share with WASIX programs.
pub(super) struct LinuxResources<Net, VsockImpl = crate::NoVsock>(
    core::marker::PhantomData<fn() -> (Net, VsockImpl)>,
);

fn watch_error_to_fs_op(error: crate::WatchError) -> syscall::FsOpError {
    match error {
        crate::WatchError::InvalidMask | crate::WatchError::InvalidWatch => FsError::Invalid.into(),
        crate::WatchError::TooManyInstances => syscall::FsOpError::TooManyFiles,
        crate::WatchError::TooManyWatches => FsError::NoSpace.into(),
        crate::WatchError::WatchExists => FsError::Exists.into(),
        crate::WatchError::NotDirectory => FsError::NotDirectory.into(),
        crate::WatchError::PermissionDenied => FsError::Access.into(),
        crate::WatchError::NotFound => FsError::NoEntry.into(),
        crate::WatchError::Fs(fs) => fs.into(),
    }
}

impl<Net: ComponentHostNetwork, VsockImpl: crate::ComponentVsockService> Resources
    for LinuxResources<Net, VsockImpl>
{
    type File = FsDescriptor;
    type Network = crate::UnixNetwork<Net, VsockImpl>;
    type Data = EpollUserData;
    type Inotify = crate::FsWatcher;
}

/// A Linux interest's 64-bit `epoll_data` rides in the WASIX record's
/// 64-bit field; the rest of the record is a WASIX program's own.
impl EpollData for EpollUserData {
    fn from_linux(data: u64) -> Self {
        Self {
            ptr: 0,
            fd: 0,
            data1: 0,
            data2: data,
        }
    }
    fn to_linux(&self) -> u64 {
        self.data2
    }
}

/// One active `MAP_SHARED` mapping bound to a [`crate::SharedPageObject`] inside
/// a Linux process, cloned across `fork(2)` so parent and child share the exact
/// same underlying physical frames even for lazily committed pages.
#[derive(Clone)]
struct SharedVma {
    start: u64,
    len: u64,
    object_id: u64,
    object: crate::SharedPageObject,
    object_offset: u64,
    file_key: Option<(u64, u64)>,
}

impl SharedVma {
    fn end(&self) -> u64 {
        self.start.saturating_add(self.len)
    }
}

/// One entry in [`SharedMemoryTable::objects`]. `staging_refs` protects an
/// in-flight `mmap`/`shmat` object across `MAP_FIXED`/`SHM_REMAP` unmaps until
/// its VMA is installed, while entries with `staging_refs == 0` and zero active
/// VMAs are dropped immediately to reclaim `UserMemoryPool` frames.
struct SharedObjectEntry {
    object: crate::SharedPageObject,
    file_key: Option<(u64, u64)>,
    staging_refs: usize,
}

/// Process-local table of [`crate::SharedPageObject`]s and active shared VMAs.
struct SharedMemoryTable {
    next_id: u64,
    objects: alloc::collections::BTreeMap<u64, SharedObjectEntry>,
    vmas: Vec<SharedVma>,
}

impl Clone for SharedMemoryTable {
    fn clone(&self) -> Self {
        let objects = self
            .objects
            .iter()
            .map(|(&id, entry)| {
                (
                    id,
                    SharedObjectEntry {
                        object: entry.object.clone(),
                        file_key: entry.file_key,
                        staging_refs: 0,
                    },
                )
            })
            .collect();
        Self {
            next_id: self.next_id,
            objects,
            vmas: self.vmas.clone(),
        }
    }
}

impl SharedMemoryTable {
    fn new() -> Self {
        Self {
            next_id: 1,
            objects: alloc::collections::BTreeMap::new(),
            vmas: Vec::new(),
        }
    }

    fn insert_object(
        &mut self,
        object: crate::SharedPageObject,
        file_key: Option<(u64, u64)>,
    ) -> u64 {
        if let Some(key) = file_key {
            for (&id, entry) in &mut self.objects {
                if entry.file_key == Some(key) {
                    entry.staging_refs = entry.staging_refs.saturating_add(1);
                    return id;
                }
            }
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.objects.insert(
            id,
            SharedObjectEntry {
                object,
                file_key,
                staging_refs: 1,
            },
        );
        id
    }

    fn consume_staging(&mut self, id: u64) {
        if let Some(entry) = self.objects.get_mut(&id) {
            entry.staging_refs = entry.staging_refs.saturating_sub(1);
        }
    }

    fn prune_if_unused(&mut self, id: u64) {
        let has_vma = self.vmas.iter().any(|vma| vma.object_id == id);
        if !has_vma
            && self
                .objects
                .get(&id)
                .is_some_and(|entry| entry.staging_refs == 0)
        {
            self.objects.remove(&id);
        }
    }

    fn release_object(&mut self, id: u64) {
        self.consume_staging(id);
        self.prune_if_unused(id);
    }

    fn get_object(&self, id: u64) -> Option<crate::SharedPageObject> {
        self.objects.get(&id).map(|entry| entry.object.clone())
    }

    fn get_entry(&self, id: u64) -> Option<(crate::SharedPageObject, Option<(u64, u64)>)> {
        self.objects
            .get(&id)
            .map(|entry| (entry.object.clone(), entry.file_key))
    }

    fn remove_vma_range(&mut self, start: u64, end: u64) {
        let mut next = Vec::with_capacity(self.vmas.len());
        let mut touched_ids = Vec::new();
        for vma in self.vmas.drain(..) {
            let v_end = vma.end();
            if v_end <= start || vma.start >= end {
                next.push(vma);
                continue;
            }
            if !touched_ids.contains(&vma.object_id) {
                touched_ids.push(vma.object_id);
            }
            if vma.start < start {
                next.push(SharedVma {
                    start: vma.start,
                    len: start - vma.start,
                    object_id: vma.object_id,
                    object: vma.object.clone(),
                    object_offset: vma.object_offset,
                    file_key: vma.file_key,
                });
            }
            if v_end > end {
                let delta = end - vma.start;
                next.push(SharedVma {
                    start: end,
                    len: v_end - end,
                    object_id: vma.object_id,
                    object: vma.object,
                    object_offset: vma.object_offset.saturating_add(delta),
                    file_key: vma.file_key,
                });
            }
        }
        self.vmas = next;
        for id in touched_ids {
            self.prune_if_unused(id);
        }
    }

    fn remap_vma_range(&mut self, from: u64, old_len: u64, to: u64, new_len: u64) {
        let from_end = from.saturating_add(old_len);
        let mut next = Vec::with_capacity(self.vmas.len() + 2);
        for vma in self.vmas.drain(..) {
            let v_end = vma.end();
            if v_end <= from || vma.start >= from_end {
                next.push(vma);
                continue;
            }
            if vma.start < from {
                next.push(SharedVma {
                    start: vma.start,
                    len: from - vma.start,
                    object_id: vma.object_id,
                    object: vma.object.clone(),
                    object_offset: vma.object_offset,
                    file_key: vma.file_key,
                });
            }
            let ov_start = vma.start.max(from);
            let ov_end = v_end.min(from_end);
            let mut moved_len = ov_end - ov_start;
            if ov_end == from_end && new_len > old_len {
                moved_len = moved_len.saturating_add(new_len - old_len);
            }
            next.push(SharedVma {
                start: to + (ov_start - from),
                len: moved_len,
                object_id: vma.object_id,
                object: vma.object.clone(),
                object_offset: vma.object_offset.saturating_add(ov_start - vma.start),
                file_key: vma.file_key,
            });
            if v_end > from_end {
                next.push(SharedVma {
                    start: from_end,
                    len: v_end - from_end,
                    object_id: vma.object_id,
                    object: vma.object,
                    object_offset: vma.object_offset.saturating_add(from_end - vma.start),
                    file_key: vma.file_key,
                });
            }
        }
        self.vmas = next;
    }

    /// Returns `(vma_page_start, vma_page_end)` ranges belonging to `file_key`
    /// whose file offset lies at or beyond `eof_page` so the caller can discard
    /// their hardware PTEs after `ftruncate`.
    fn pages_beyond_eof(&self, file_key: (u64, u64), eof_page: u64) -> Vec<(u64, u64)> {
        let mut ranges = Vec::new();
        for vma in &self.vmas {
            if vma.file_key != Some(file_key) {
                continue;
            }
            let map_file_end = vma.object_offset.saturating_add(vma.len);
            if map_file_end <= eof_page {
                continue;
            }
            let trim_start_off = eof_page.max(vma.object_offset);
            let addr_start = vma.start + (trim_start_off - vma.object_offset);
            let addr_end = vma.end();
            if addr_start < addr_end {
                ranges.push((addr_start, addr_end));
            }
        }
        ranges
    }
}

/// Outcome of resolving a demand-backing fault on an uncommitted `PrivateFile`
/// or `Shared` page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BackingFaultError {
    /// Page lies beyond file EOF or backing I/O failed -> `SIGBUS` / `EFAULT`.
    Bus,
    /// Page is not mapped with a backing VMA or was unmapped concurrently -> `SIGSEGV` / `EFAULT`.
    NotMapped,
    /// User memory pool exhausted while allocating a frame.
    OutOfMemory,
}

/// Static-dispatch backing fault resolver used by [`LinuxMemory`] when a kernel
/// syscall (`read`, `write`, `populate`, `atomic_*`) touches an uncommitted
/// demand-paged file or shared page.
trait BackingFaultResolver: Send + Sync {
    fn handles_backing(&self) -> bool;

    fn lookup_sysv_shm(&self, _shmid: i32) -> Option<crate::SharedPageObject> {
        None
    }

    fn resolve_page<'a>(
        &'a self,
        page_va: VirtAddr,
        for_write: bool,
    ) -> impl core::future::Future<Output = Result<(), BackingFaultError>> + Send + 'a;
}

/// Zero-sized fallback resolver for lightweight unit tests that construct
/// [`LinuxMemory`] without a container filesystem.
struct NoBackingResolver;

impl BackingFaultResolver for NoBackingResolver {
    fn handles_backing(&self) -> bool {
        false
    }

    async fn resolve_page(
        &self,
        _page_va: VirtAddr,
        _for_write: bool,
    ) -> Result<(), BackingFaultError> {
        Err(BackingFaultError::NotMapped)
    }
}

/// Backing fault resolver wired to a live Linux process's [`LinuxShared`]
/// address space, VMA table, and container filesystem + [`crate::FilePageCache`].
struct ContainerBacking<'a, CpuImpl, Net, StorageImpl, VsockImpl, Space>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    shared: &'a LinuxShared<CpuImpl, Net, StorageImpl, VsockImpl, Space>,
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, Space> BackingFaultResolver
    for ContainerBacking<'_, CpuImpl, Net, StorageImpl, VsockImpl, Space>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
    Space: UserSpace,
{
    fn handles_backing(&self) -> bool {
        true
    }

    fn lookup_sysv_shm(&self, shmid: i32) -> Option<crate::SharedPageObject> {
        self.shared.current_ipc().sysv_shm().shared_object(shmid)
    }

    async fn resolve_page(
        &self,
        page_va: VirtAddr,
        for_write: bool,
    ) -> Result<(), BackingFaultError> {
        let Some(vma) = self.shared.maps_source.lookup_vma(page_va.raw() as u64) else {
            return Err(BackingFaultError::NotMapped);
        };
        let dns_servers = self
            .shared
            .runtime_state
            .network_service()
            .map(|service| service.dns_servers())
            .unwrap_or_default();
        let fs = self.shared.current_filesystem();
        resolve_backing_page_in_container(
            &*self.shared.space,
            &self.shared.shared_mem,
            &self.shared.container,
            &fs,
            &dns_servers,
            vma,
            page_va,
            for_write,
        )
        .await
    }
}

/// A process's address space as the system-call decoder sees it.
struct LinuxMemory<'a, Space, Resolver = NoBackingResolver> {
    space: &'a Space,
    /// The platform's user range, whose start is the lowest mappable
    /// address.
    user: VirtRange,
    /// Initial-stack growth region (`VM_GROWSDOWN`, bounded by `RLIMIT_STACK`
    /// and the highest ELF segment), so kernel writes such as signal frames
    /// (`setup_signal_frame`) or syscall outputs into a fresh stack page
    /// expand the initial stack on demand just as Linux `copy_to_user` does.
    stack_growth: Option<VirtRange>,
    /// Process-wide table of shared memory objects and `MAP_SHARED` VMAs.
    shared_mem: Option<&'a spin::Mutex<SharedMemoryTable>>,
    /// Container-wide cache of file-backed `SharedPageObject`s.
    shared_files: Option<&'a crate::linux_container::SharedFileCache>,
    /// Live swap service handle and registered native space ID for async
    /// fault-in of swapped-out private pages during syscall memory accesses.
    swap: Option<(crate::SwapHandle, u64)>,
    /// Demand-backing resolver for uncommitted file-backed / shared pages.
    backing: Resolver,
}

impl<Space: UserSpace, Resolver: BackingFaultResolver> LinuxMemory<'_, Space, Resolver> {
    async fn fault_in_backing_range(
        &self,
        address: u64,
        length: usize,
        for_write: bool,
    ) -> Result<(), BackingFaultError> {
        if length == 0 {
            return Ok(());
        }
        let start = usize::try_from(address).map_err(|_| BackingFaultError::NotMapped)?;
        let end = start
            .checked_add(length)
            .ok_or(BackingFaultError::NotMapped)?;
        let first_page = VirtAddr::new(start).page_floor();
        let span = end
            .next_multiple_of(PhysFrame::SIZE)
            .saturating_sub(first_page.raw());
        let Some(page) = self
            .space
            .first_backing_fault_in(VirtRange::new(first_page, span))
        else {
            return Ok(());
        };
        self.backing.resolve_page(page, for_write).await
    }

    async fn fault_in_range(
        &self,
        address: u64,
        length: usize,
    ) -> Result<(), Option<crate::SwapFaultError>> {
        if length == 0 {
            return Ok(());
        }
        let Some((swap, space_id)) = &self.swap else {
            return Err(Some(crate::SwapFaultError::NotConfigured));
        };
        let start = usize::try_from(address).map_err(|_| None)?;
        let end = start.checked_add(length).ok_or(None)?;
        let first_page = VirtAddr::new(start).page_floor();
        let span = end
            .next_multiple_of(PhysFrame::SIZE)
            .saturating_sub(first_page.raw());
        let Some(page) = self
            .space
            .first_swapped_in(VirtRange::new(first_page, span))
        else {
            return Ok(());
        };
        swap.fault_in_native(*space_id, page).await.map_err(Some)
    }
    /// Ensures any `MAP_SHARED` page overlapping `[address, address + length)`
    /// has its [`crate::SharedPageObject`] frame attached in `self.space`
    /// before a kernel read, write, or atomic operation touches it.
    fn ensure_shared_attached(&self, address: u64, length: usize, allocate: bool) {
        if self.backing.handles_backing() {
            return;
        }
        let Some(shared_mem) = self.shared_mem else {
            return;
        };
        if length == 0 {
            return;
        }
        let Some(end) = address.checked_add(length as u64) else {
            return;
        };
        let page_size = PhysFrame::SIZE as u64;
        let first_page = address & !(page_size - 1);
        let last_page = end.next_multiple_of(page_size);
        let hits: Vec<(u64, u64, crate::SharedPageObject, u64)> = {
            let guard = shared_mem.lock();
            guard
                .vmas
                .iter()
                .filter_map(|vma| {
                    let ov_start = vma.start.max(first_page);
                    let ov_end = vma.end().min(last_page);
                    (ov_start < ov_end).then(|| {
                        (
                            ov_start,
                            ov_end,
                            vma.object.clone(),
                            vma.object_offset.saturating_add(ov_start - vma.start),
                        )
                    })
                })
                .collect()
        };
        for (ov_start, ov_end, object, mut obj_off) in hits {
            let mut base = ov_start;
            while base < ov_end {
                let page_idx = obj_off / page_size;
                let frame = if allocate {
                    object.get_or_alloc_frame(page_idx).ok()
                } else {
                    object.get_frame(page_idx)
                };
                if let Some(frame) = frame {
                    let _ = self
                        .space
                        .attach_shared_frame(VirtAddr::new(base as usize), frame);
                }
                base += page_size;
                obj_off += page_size;
            }
        }
    }

    fn expand_stack_for(&self, address: u64, length: usize) -> bool {
        let Some(growth) = self.stack_growth else {
            return false;
        };
        if length == 0 {
            return false;
        }
        let Ok(start_raw) = usize::try_from(address) else {
            return false;
        };
        let Some(end_raw) = start_raw.checked_add(length) else {
            return false;
        };
        let mut page = VirtAddr::new(start_raw).page_floor().raw();
        let end_page = end_raw.next_multiple_of(PhysFrame::SIZE);
        let mut expanded = false;
        while page < end_page {
            let page_addr = VirtAddr::new(page);
            if growth.contains(page_addr) {
                let range = VirtRange::new(page_addr, PhysFrame::SIZE);
                match self
                    .space
                    .map(range, &[], PageFlags::READ | PageFlags::WRITE)
                {
                    Ok(()) => expanded = true,
                    Err(NativeError::Overlap) => {}
                    Err(_) => return false,
                }
            }
            page += PhysFrame::SIZE;
        }
        expanded
    }
}

impl<Space: UserSpace, Resolver: BackingFaultResolver> UserMemory
    for LinuxMemory<'_, Space, Resolver>
{
    async fn read(&self, address: u64, output: &mut [u8]) -> Result<(), MemoryFault> {
        self.ensure_shared_attached(address, output.len(), false);
        loop {
            match self.space.read(VirtAddr::new(address as usize), output) {
                Ok(()) => return Ok(()),
                Err(NativeError::Swapped) => self
                    .fault_in_range(address, output.len())
                    .await
                    .map_err(|_| MemoryFault)?,
                Err(NativeError::BackingFault) => self
                    .fault_in_backing_range(address, output.len(), false)
                    .await
                    .map_err(|_| MemoryFault)?,
                Err(_) => return Err(MemoryFault),
            }
        }
    }

    async fn read_unrestricted(&self, address: u64, output: &mut [u8]) -> Result<(), MemoryFault> {
        self.ensure_shared_attached(address, output.len(), false);
        loop {
            match self
                .space
                .read_unrestricted(VirtAddr::new(address as usize), output)
            {
                Ok(()) => return Ok(()),
                Err(NativeError::Swapped) => self
                    .fault_in_range(address, output.len())
                    .await
                    .map_err(|_| MemoryFault)?,
                Err(NativeError::BackingFault) => self
                    .fault_in_backing_range(address, output.len(), false)
                    .await
                    .map_err(|_| MemoryFault)?,
                Err(_) => return Err(MemoryFault),
            }
        }
    }

    async fn check_writable(&self, address: u64, length: usize) -> Result<(), MemoryFault> {
        let mut expanded = false;
        loop {
            match self
                .space
                .check_writable(VirtAddr::new(address as usize), length)
            {
                Ok(()) => return Ok(()),
                Err(NativeError::Swapped) => self
                    .fault_in_range(address, length)
                    .await
                    .map_err(|_| MemoryFault)?,
                Err(NativeError::NotMapped)
                    if !expanded && self.expand_stack_for(address, length) =>
                {
                    expanded = true;
                }
                Err(_) => return Err(MemoryFault),
            }
        }
    }

    async fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryFault> {
        self.ensure_shared_attached(address, bytes.len(), true);
        let mut expanded = false;
        loop {
            match self.space.write(VirtAddr::new(address as usize), bytes) {
                Ok(()) => return Ok(()),
                Err(NativeError::Swapped) => self
                    .fault_in_range(address, bytes.len())
                    .await
                    .map_err(|_| MemoryFault)?,
                Err(NativeError::BackingFault) => self
                    .fault_in_backing_range(address, bytes.len(), true)
                    .await
                    .map_err(|_| MemoryFault)?,
                Err(NativeError::NotMapped)
                    if !expanded && self.expand_stack_for(address, bytes.len()) =>
                {
                    expanded = true;
                }
                Err(_) => return Err(MemoryFault),
            }
        }
    }

    async fn atomic_load_u32(&self, address: u64) -> Result<u32, MemoryFault> {
        self.ensure_shared_attached(address, 4, false);
        loop {
            match self.space.atomic_load_u32(VirtAddr::new(address as usize)) {
                Ok(value) => return Ok(value),
                Err(NativeError::Swapped) => self
                    .fault_in_range(address, 4)
                    .await
                    .map_err(|_| MemoryFault)?,
                Err(NativeError::BackingFault) => self
                    .fault_in_backing_range(address, 4, false)
                    .await
                    .map_err(|_| MemoryFault)?,
                Err(_) => return Err(MemoryFault),
            }
        }
    }

    fn try_atomic_load_u32(&self, address: u64) -> Result<Option<u32>, MemoryFault> {
        self.ensure_shared_attached(address, 4, false);
        match self.space.atomic_load_u32(VirtAddr::new(address as usize)) {
            Ok(value) => Ok(Some(value)),
            Err(NativeError::Swapped | NativeError::BackingFault) => Ok(None),
            Err(_) => Err(MemoryFault),
        }
    }

    async fn atomic_store_u32(&mut self, address: u64, value: u32) -> Result<(), MemoryFault> {
        self.ensure_shared_attached(address, 4, true);
        loop {
            match self
                .space
                .atomic_store_u32(VirtAddr::new(address as usize), value)
            {
                Ok(()) => return Ok(()),
                Err(NativeError::Swapped) => self
                    .fault_in_range(address, 4)
                    .await
                    .map_err(|_| MemoryFault)?,
                Err(NativeError::BackingFault) => self
                    .fault_in_backing_range(address, 4, true)
                    .await
                    .map_err(|_| MemoryFault)?,
                Err(_) => return Err(MemoryFault),
            }
        }
    }

    async fn atomic_compare_exchange_u32(
        &mut self,
        address: u64,
        expected: u32,
        desired: u32,
    ) -> Result<Result<u32, u32>, MemoryFault> {
        self.ensure_shared_attached(address, 4, true);
        loop {
            match self.space.atomic_compare_exchange_u32(
                VirtAddr::new(address as usize),
                expected,
                desired,
            ) {
                Ok(result) => return Ok(result),
                Err(NativeError::Swapped) => self
                    .fault_in_range(address, 4)
                    .await
                    .map_err(|_| MemoryFault)?,
                Err(NativeError::BackingFault) => self
                    .fault_in_backing_range(address, 4, true)
                    .await
                    .map_err(|_| MemoryFault)?,
                Err(_) => return Err(MemoryFault),
            }
        }
    }

    fn is_page_shared(&self, address: u64) -> bool {
        self.space.is_page_shared(VirtAddr::new(address as usize))
    }

    fn collect_shared_dirty(
        &self,
        object_id: u64,
        file_offset: u64,
        valid_len: u64,
    ) -> Option<Vec<(u64, Vec<u8>)>> {
        let object = self.shared_mem?.lock().get_object(object_id)?;
        Some(object.collect_dirty_runs(file_offset, valid_len))
    }

    fn mark_shared_clean(&self, object_id: u64, file_offset: u64, bytes: &[u8]) {
        if let Some(shared_mem) = self.shared_mem
            && let Some(object) = shared_mem.lock().get_object(object_id)
        {
            object.mark_clean(file_offset, bytes);
        }
    }
}

fn page_range(address: u64, length: u64) -> VirtRange {
    VirtRange::new(VirtAddr::new(address as usize), length as usize)
}

/// A refusal of a memory-map call the decoder already validated. Only the
/// address space's own limits reach the process; anything else means the
/// decoder and the space disagree on a range, a kernel defect.
fn map_error(error: NativeError) -> MapError {
    match error {
        NativeError::OutOfMemory => MapError::OutOfMemory,
        NativeError::Address => MapError::Address,
        NativeError::Overlap => MapError::Occupied,
        error @ (NativeError::NotMapped
        | NativeError::BackingFault
        | NativeError::Swapped
        | NativeError::Register) => {
            panic!("a validated Linux memory-map call was refused: {error}")
        }
    }
}

impl<Space: UserSpace, Resolver: BackingFaultResolver> VirtualMemory
    for LinuxMemory<'_, Space, Resolver>
{
    fn lowest_address(&self) -> u64 {
        self.user.start.raw() as u64
    }

    fn map_anywhere(&mut self, hint: u64, length: u64, access: PageFlags) -> Result<u64, MapError> {
        self.space
            .map_anywhere(VirtAddr::new(hint as usize), length as usize, access)
            .map(|range| range.start.raw() as u64)
            .map_err(map_error)
    }

    fn map_at(&mut self, address: u64, length: u64, access: PageFlags) -> Result<(), MapError> {
        self.space
            .map(page_range(address, length), &[], access)
            .map_err(map_error)
    }

    fn map_device_at(
        &mut self,
        address: u64,
        length: u64,
        access: PageFlags,
        mapping: Arc<SharedDeviceMapping>,
        offset: u64,
    ) -> Result<(), MapError> {
        self.space
            .map_device_at(page_range(address, length), access, mapping, offset)
            .map_err(map_error)
    }

    fn map_device_anywhere(
        &mut self,
        hint: u64,
        length: u64,
        access: PageFlags,
        mapping: Arc<SharedDeviceMapping>,
        offset: u64,
    ) -> Result<u64, MapError> {
        self.space
            .map_device_anywhere(
                VirtAddr::new(hint as usize),
                length as usize,
                access,
                mapping,
                offset,
            )
            .map(|range| range.start.raw() as u64)
            .map_err(map_error)
    }

    fn unmap(&mut self, address: u64, length: u64) {
        let swapped_before = self.space.swapped_bytes();
        self.space
            .unmap(page_range(address, length))
            .unwrap_or_else(|error| panic!("unmapping a validated Linux range: {error}"));
        if self.space.swapped_bytes() < swapped_before
            && let Some((swap, _)) = &self.swap
        {
            swap.poke();
        }
    }

    fn protect(&mut self, address: u64, length: u64, access: PageFlags) -> Result<(), MapError> {
        self.space
            .protect(page_range(address, length), access)
            .map_err(map_error)
    }

    fn discard(&mut self, address: u64, length: u64) {
        let swapped_before = self.space.swapped_bytes();
        self.space
            .discard(page_range(address, length))
            .unwrap_or_else(|error| panic!("discarding a validated Linux range: {error}"));
        if self.space.swapped_bytes() < swapped_before
            && let Some((swap, _)) = &self.swap
        {
            swap.poke();
        }
    }

    fn remap(&mut self, from: u64, length: u64, to: u64, new_length: u64) -> Result<(), MapError> {
        self.space
            .remap(page_range(from, length), page_range(to, new_length))
            .map_err(map_error)
    }

    fn region(&self, start: u64, end: u64) -> Option<Region> {
        if start >= end {
            return None;
        }
        self.space
            .mapping(page_range(start, end - start))
            .map(|mapping| Region {
                start: mapping.range.start.raw() as u64,
                end: mapping.range.end().raw() as u64,
                access: mapping.flags,
            })
    }

    fn free_range(&self, hint: u64, length: u64) -> Option<u64> {
        self.space
            .free_range(VirtAddr::new(hint as usize), length as usize)
            .map(|start| start.raw() as u64)
    }

    async fn populate(&mut self, address: u64, bytes: &[u8]) -> Result<(), MapError> {
        self.ensure_shared_attached(address, bytes.len(), true);
        loop {
            match self.space.populate(VirtAddr::new(address as usize), bytes) {
                Ok(()) => return Ok(()),
                Err(NativeError::Swapped) => {
                    self.fault_in_range(address, bytes.len())
                        .await
                        .map_err(|err| match err {
                            Some(
                                crate::SwapFaultError::AddressSpace
                                | crate::SwapFaultError::OutOfFrames,
                            ) => MapError::OutOfMemory,
                            _ => MapError::Address,
                        })?;
                }
                Err(NativeError::BackingFault) => {
                    self.fault_in_backing_range(address, bytes.len(), true)
                        .await
                        .map_err(|err| match err {
                            BackingFaultError::OutOfMemory => MapError::OutOfMemory,
                            BackingFaultError::Bus | BackingFaultError::NotMapped => {
                                MapError::Address
                            }
                        })?;
                }
                Err(NativeError::OutOfMemory) => return Err(MapError::OutOfMemory),
                Err(NativeError::Address | NativeError::NotMapped) => {
                    return Err(MapError::Address);
                }
                Err(error @ (NativeError::Overlap | NativeError::Register)) => {
                    panic!("populating a validated Linux mapping was refused: {error}")
                }
            }
        }
    }

    fn supports_demand_file_mapping(&self) -> bool {
        self.space.supports_demand_backing() && self.backing.handles_backing()
    }

    fn create_shared_anonymous(&mut self) -> u64 {
        let Some(shared_mem) = self.shared_mem else {
            return 0;
        };
        shared_mem
            .lock()
            .insert_object(crate::SharedPageObject::new_anonymous(), None)
    }

    fn acquire_shared_file(&mut self, dev: u64, ino: u64) -> u64 {
        let Some(shared_mem) = self.shared_mem else {
            return 0;
        };
        let object = match self.shared_files {
            Some(cache) => cache.get_or_create(dev, ino),
            None => crate::SharedPageObject::new_file_backed(),
        };
        shared_mem.lock().insert_object(object, Some((dev, ino)))
    }

    fn acquire_sysv_shm(&mut self, shmid: i32) -> u64 {
        let Some(shared_mem) = self.shared_mem else {
            return 0;
        };
        let object = if self.backing.handles_backing() {
            self.backing.lookup_sysv_shm(shmid)
        } else {
            self.shared_files
                .and_then(|cache| cache.get_sysv_shm(shmid))
        };
        let Some(object) = object else {
            return 0;
        };
        shared_mem.lock().insert_object(object, None)
    }

    fn load_shared_page(
        &mut self,
        object_id: u64,
        page_index: u64,
        bytes: &[u8],
    ) -> Result<(), MapError> {
        let Some(shared_mem) = self.shared_mem else {
            return Ok(());
        };
        let Some(object) = shared_mem.lock().get_object(object_id) else {
            return Err(MapError::Address);
        };
        object
            .load_file_page(page_index, bytes)
            .map(|_| ())
            .map_err(map_error)
    }

    fn release_shared_object(&mut self, object_id: u64) {
        if let Some(shared_mem) = self.shared_mem {
            shared_mem.lock().release_object(object_id);
        }
    }

    fn map_shared_at(
        &mut self,
        address: u64,
        length: u64,
        access: PageFlags,
        object_id: u64,
        object_offset: u64,
        attach_len: u64,
    ) -> Result<(), MapError> {
        let Some(shared_mem) = self.shared_mem else {
            return self.map_at(address, length, access);
        };
        self.space
            .map_region(page_range(address, length), access, RegionKind::Shared)
            .map_err(map_error)?;
        let entry = shared_mem.lock().get_entry(object_id);
        if let Some((object, file_key)) = entry {
            if let Err(err) =
                self.attach_object_range(address, &object, object_offset, attach_len.min(length))
            {
                let _ = self.space.unmap(page_range(address, length));
                return Err(err);
            }
            let mut guard = shared_mem.lock();
            guard.consume_staging(object_id);
            guard.vmas.push(SharedVma {
                start: address,
                len: length,
                object_id,
                object,
                object_offset,
                file_key,
            });
        }
        Ok(())
    }

    fn map_shared_anywhere(
        &mut self,
        hint: u64,
        length: u64,
        access: PageFlags,
        object_id: u64,
        object_offset: u64,
        attach_len: u64,
    ) -> Result<u64, MapError> {
        let Some(shared_mem) = self.shared_mem else {
            return self.map_anywhere(hint, length, access);
        };
        let range = self
            .space
            .map_region_anywhere(
                VirtAddr::new(hint as usize),
                length as usize,
                access,
                RegionKind::Shared,
            )
            .map_err(map_error)?;
        let address = range.start.raw() as u64;
        let entry = shared_mem.lock().get_entry(object_id);
        if let Some((object, file_key)) = entry {
            if let Err(err) =
                self.attach_object_range(address, &object, object_offset, attach_len.min(length))
            {
                let _ = self.space.unmap(range);
                return Err(err);
            }
            let mut guard = shared_mem.lock();
            guard.consume_staging(object_id);
            guard.vmas.push(SharedVma {
                start: address,
                len: length,
                object_id,
                object,
                object_offset,
                file_key,
            });
        }
        Ok(address)
    }

    fn map_private_file_at(
        &mut self,
        address: u64,
        length: u64,
        access: PageFlags,
        stage_id: u64,
        staged_len: u64,
    ) -> Result<(), MapError> {
        self.space
            .map_region(page_range(address, length), access, RegionKind::PrivateFile)
            .map_err(map_error)?;
        if stage_id != 0
            && staged_len > 0
            && let Err(err) = self.install_staged_private(address, stage_id)
        {
            let _ = self.space.unmap(page_range(address, length));
            return Err(err);
        }
        Ok(())
    }

    fn map_private_file_anywhere(
        &mut self,
        hint: u64,
        length: u64,
        access: PageFlags,
        stage_id: u64,
        staged_len: u64,
    ) -> Result<u64, MapError> {
        let range = self
            .space
            .map_region_anywhere(
                VirtAddr::new(hint as usize),
                length as usize,
                access,
                RegionKind::PrivateFile,
            )
            .map_err(map_error)?;
        let address = range.start.raw() as u64;
        if stage_id != 0
            && staged_len > 0
            && let Err(err) = self.install_staged_private(address, stage_id)
        {
            let _ = self.space.unmap(range);
            return Err(err);
        }
        Ok(address)
    }

    fn apply_shared_file_write(&mut self, object_id: u64, file_offset: u64, bytes: &[u8]) -> bool {
        let Some(shared_mem) = self.shared_mem else {
            return false;
        };
        let Some(object) = shared_mem.lock().get_object(object_id) else {
            return false;
        };
        object.apply_file_write(file_offset, bytes);
        true
    }

    fn unmap_shared_vma(&mut self, start: u64, end: u64) {
        if let Some(shared_mem) = self.shared_mem {
            shared_mem.lock().remove_vma_range(start, end);
        }
    }

    fn remap_shared_vma(&mut self, from: u64, old_len: u64, to: u64, new_len: u64) {
        if let Some(shared_mem) = self.shared_mem {
            shared_mem
                .lock()
                .remap_vma_range(from, old_len, to, new_len);
        }
    }

    fn attach_shared_tail(
        &mut self,
        address: u64,
        object_id: u64,
        object_offset: u64,
        attach_len: u64,
    ) -> Result<(), MapError> {
        let Some(shared_mem) = self.shared_mem else {
            return Ok(());
        };
        let Some(object) = shared_mem.lock().get_object(object_id) else {
            return Ok(());
        };
        self.attach_object_range(address, &object, object_offset, attach_len)
    }
    fn serialize_active_slices(&self) {
        self.space.serialize_active_slices();
    }

    fn set_guard_pages(
        &mut self,
        address: u64,
        length: u64,
        guarded: bool,
    ) -> Result<(), MapError> {
        self.space
            .set_guard(page_range(address, length), guarded)
            .map_err(map_error)
    }
}

impl<Space: UserSpace, Resolver> LinuxMemory<'_, Space, Resolver> {
    fn attach_object_range(
        &self,
        address: u64,
        object: &crate::SharedPageObject,
        object_offset: u64,
        attach_len: u64,
    ) -> Result<(), MapError> {
        let page_size = PhysFrame::SIZE as u64;
        let pages = attach_len.div_ceil(page_size);
        for index in 0..pages {
            let page_idx = (object_offset / page_size) + index;
            if let Some(frame) = object.get_frame(page_idx) {
                let va = VirtAddr::new((address + index * page_size) as usize);
                self.space
                    .attach_shared_frame(va, frame)
                    .map_err(map_error)?;
            }
        }
        Ok(())
    }

    fn install_staged_private(&self, address: u64, stage_id: u64) -> Result<(), MapError> {
        let Some(shared_mem) = self.shared_mem else {
            return Ok(());
        };
        let Some(SharedObjectEntry {
            object: stage_obj, ..
        }) = shared_mem.lock().objects.remove(&stage_id)
        else {
            return Ok(());
        };
        let page_size = PhysFrame::SIZE as u64;
        for (rel_idx, frame) in stage_obj.drain_unique_frames() {
            let va = VirtAddr::new((address + rel_idx * page_size) as usize);
            self.space
                .install_private_frame(va, frame)
                .map_err(map_error)?;
        }
        Ok(())
    }
}

/// Wasm/WASIX execution handles forwarded from the program service so a Linux
/// process can `execve`/`execveat` into a Wasm module or component.
pub(super) struct LinuxWasmRuntime<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    pub(super) filesystem: Option<Namespace<StorageImpl>>,
    pub(super) progress: helios_hal::watchdog::ProgressCounter,
    pub(super) engine: crate::wasmtime_adapter::WasmtimeEngine,
    pub(super) runtime: crate::wasmtime_adapter::WasmtimeComponentRuntime<CpuImpl>,
    pub(super) preview1_core_linker:
        CoreLinker<Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    pub(super) shared_memory_pool: Arc<Mutex<SharedMemoryPool>>,
    pub(super) core_module_instance_pre_cache:
        CoreModuleInstancePreCache<CpuImpl, Net, StorageImpl, VsockImpl>,
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> Clone
    for LinuxWasmRuntime<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn clone(&self) -> Self {
        Self {
            filesystem: self.filesystem.clone(),
            progress: self.progress.clone(),
            engine: self.engine.clone(),
            runtime: self.runtime.clone(),
            preview1_core_linker: self.preview1_core_linker.clone(),
            shared_memory_pool: self.shared_memory_pool.clone(),
            core_module_instance_pre_cache: self.core_module_instance_pre_cache.clone(),
        }
    }
}

/// Runtime handles forwarded from the program service into a Linux process so
/// `fork` can register child instances and `execve`/`execveat` can replace the
/// image with either a Linux ELF or a Wasm/WASIX program.
pub(super) struct LinuxExecRuntime<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    pub(super) exec_context: ProgramExecContext<CpuImpl, Net, StorageImpl, VsockImpl>,
    pub(super) native_spaces:
        crate::NativeSpaceRegistry<<CpuImpl::Native as NativeExecution>::Space>,
    pub(super) wasm: Option<LinuxWasmRuntime<CpuImpl, Net, StorageImpl, VsockImpl>>,
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> Clone
    for LinuxExecRuntime<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn clone(&self) -> Self {
        Self {
            exec_context: self.exec_context.clone(),
            native_spaces: self.native_spaces.clone(),
            wasm: self.wasm.clone(),
        }
    }
}

/// Validated replacement image prepared by `ContextThread::prepare_exec`
/// before committing the point-of-no-return `execve`/`execveat` transition.
enum PreparedExec<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    Linux {
        executable: Box<LinuxExecutable>,
        exe_path: String,
        argv: Vec<String>,
        env: Vec<String>,
        credentials: syscall::Credentials,
        secure: bool,
    },
    Wasm {
        executable: ProgramExecutable<CpuImpl, Net, StorageImpl, VsockImpl>,
        argv: ProgramArgv,
        env: Vec<(String, String)>,
    },
}

/// A prepared `execve`/`execveat` payload handed from the calling thread to
/// the process lifecycle driver.
type ExecHandoff<CpuImpl, Net, StorageImpl, VsockImpl> = (
    Box<PreparedExec<CpuImpl, Net, StorageImpl, VsockImpl>>,
    Process<LinuxResources<Net, VsockImpl>>,
);

/// Process-wide host state shared across every thread task of one Linux
/// process.
struct LinuxShared<CpuImpl, Net, StorageImpl, VsockImpl, Space>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    cpu: CpuImpl,
    timer: crate::Timer<CpuImpl>,
    spawner: crate::InstanceSpawner<CpuImpl>,
    runtime_state: HostRuntimeState<CpuImpl, Net, StorageImpl, VsockImpl>,
    exec_runtime: LinuxExecRuntime<CpuImpl, Net, StorageImpl, VsockImpl>,
    read_serial: crate::SerialReader,
    write_serial: crate::DebugSerialWriter,
    output_mode: OutputMode,
    launched_instance: crate::RegisteredInstance,
    signal_state: WasixSignalState,
    container: Arc<crate::LinuxContainer<StorageImpl>>,
    /// Active namespace set (`user`, `pid`, `pid_for_children`, `mnt`, `net`,
    /// `ipc`, `uts`) of this Linux process.
    namespaces: crate::LinuxNamespaceSet<StorageImpl>,
    /// Shared handle to this process's live [`syscall::UserNamespace`] (mirrors
    /// `Process::user_ns_handle()`). Never held across `.await`.
    user_ns_handle: Arc<spin::Mutex<syscall::UserNamespace>>,
    /// Ordered PID-namespace ancestry `(PidNamespace, pid_in_ns)` from root
    /// down to this process's own PID namespace.
    pid_chain: Vec<(syscall::PidNamespace, NonZeroU32)>,
    /// Per-PID-namespace `(ProcRegistry, pid_in_ns, ppid_in_ns)` registrations
    /// mirroring `pid_chain`.
    proc_entries: Vec<(crate::ProcRegistry, u32, u32)>,
    unix_sockets: LinuxUnixSocketRegistry<Net, VsockImpl>,
    grants: LinuxGrants,
    pid: NonZeroU32,
    ppid: u32,
    exe_path: String,
    argv: Vec<String>,
    env: Vec<String>,
    auxv: Vec<u8>,
    cwd_handle: Arc<spin::Mutex<String>>,
    descriptors_handle: Arc<spin::Mutex<Descriptors<LinuxResources<Net, VsockImpl>>>>,
    credentials_handle: Arc<spin::Mutex<syscall::Credentials>>,
    maps_source: syscall::ProcMapsSource<LinuxResources<Net, VsockImpl>>,
    proc_signals: Arc<ProcessSignals>,
    /// Process-wide terminal state (`termios`, window size, stream TTY flags).
    /// Never held across `.await`.
    tty: spin::Mutex<LinuxTtyState>,
    /// Bytes drained from the debug serial ring during non-blocking reads or
    /// readiness checks so `poll`/`epoll`/`read(O_NONBLOCK)` never drop input.
    /// Never held across `.await`.
    serial_peek: spin::Mutex<Vec<u8>>,
    /// The process's view of wall time, which `clock_settime` moves as
    /// WASIX's `clock_time_set` moves a program's. Never held across `.await`.
    clock: spin::Mutex<
        crate::KernelClock<CpuImpl, HostRuntimeState<CpuImpl, Net, StorageImpl, VsockImpl>>,
    >,
    abi: Abi,
    registers: abi::SystemCallRegisters,
    user: VirtRange,
    stack_top: u64,
    stack_base: usize,
    image_end: usize,
    /// User-executable `rt_sigreturn` trampoline page on ABIs that supply one
    /// (AArch64), or `0` on ABIs that require `SA_RESTORER` (x86-64).
    sigreturn_trampoline: u64,
    /// Mapped virtual memory regions exposed via `/proc/<pid>/maps` and `smaps`.
    /// Never held across `.await`.
    maps: spin::Mutex<Vec<crate::ProcMapEntry>>,
    space: Arc<Space>,
    /// Live registration of `space` in [`crate::NativeSpaceRegistry`] for swap
    /// eviction, activity aging, async fault-in, and teardown orphan cleanup.
    /// Shared across `CLONE_VM` processes via `Arc` and replaced on `execve`.
    swap_registration:
        Arc<crate::RegisteredNativeSpace<<CpuImpl::Native as NativeExecution>::Space>>,
    /// Shared memory objects and active `MAP_SHARED` VMA bindings for this
    /// address space (shared on `CLONE_VM`, cloned on `fork` so parent and
    /// child share the underlying `SharedPageObject`s).
    shared_mem: Arc<spin::Mutex<SharedMemoryTable>>,
    /// Summed user-slice ticks across every thread of the process
    /// (`CLOCK_PROCESS_CPUTIME_ID`).
    process_cpu_ticks: AtomicU64,
    /// Summed kernel syscall ticks across every thread of the process
    /// (`times(2)` `tms_stime` and `getrusage(2)` `ru_stime`).
    process_sys_ticks: AtomicU64,
    /// High-water mark of mapped user address space in KiB (`ru_maxrss`).
    peak_rss_kib: AtomicU64,
    /// Cursor of the last syslog trace event consumed by `SYSLOG_ACTION_READ`.
    syslog_cursor: spin::Mutex<u64>,
    /// Minimum trace timestamp admitted after `SYSLOG_ACTION_CLEAR` /
    /// `SYSLOG_ACTION_READ_CLEAR`.
    syslog_clear_after: AtomicU64,
    /// First host-level failure (user memory exhaustion or instance kill)
    /// observed on any thread of the process.
    fatal_error: spin::Mutex<Option<ProgramExecError>>,
    /// Prepared `execve`/`execveat` handoff submitted by any thread of the
    /// process; first caller wins, condemns sibling threads, and the process
    /// driver commits the replacement once every thread task has drained.
    exec_handoff: spin::Mutex<Option<ExecHandoff<CpuImpl, Net, StorageImpl, VsockImpl>>>,
    /// Detached thread tasks still executing or dropping their process/space
    /// handles.
    running_tasks: AtomicUsize,
    tasks_drained: helios_sync::Notify,
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, Space>
    LinuxShared<CpuImpl, Net, StorageImpl, VsockImpl, Space>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    /// Where the initial stack may grow down into: from its initial pages
    /// down as far as the process's current `RLIMIT_STACK` allows, stopping
    /// above the highest ELF segment.
    fn stack_growth(&self, limit: u64) -> VirtRange {
        let lowest = (self.stack_top.saturating_sub(limit) as usize).max(self.image_end);
        VirtRange::new(
            VirtAddr::new(lowest),
            self.stack_base.saturating_sub(lowest),
        )
    }

    fn record_activity(&self) {
        self.swap_registration
            .record_activity(self.runtime_state.uptime_nanos(self.cpu.now().ticks()));
    }

    fn swap_pair(&self) -> Option<(crate::SwapHandle, u64)> {
        self.swap_registration
            .swap_handle()
            .map(|handle| (handle, self.swap_registration.space_id()))
    }

    fn current_filesystem(&self) -> triomphe::Arc<crate::ContainerFilesystem<StorageImpl>> {
        self.namespaces.mnt().filesystem().clone()
    }

    fn current_mnt_ns(&self) -> crate::MountNamespace<StorageImpl> {
        self.namespaces.mnt()
    }

    fn current_uts(&self) -> crate::UtsNamespace {
        self.namespaces.uts()
    }

    fn current_net(&self) -> crate::NetNamespace {
        self.namespaces.net()
    }

    fn current_ipc(&self) -> crate::IpcNamespace {
        self.namespaces.ipc()
    }

    fn current_user_ns(&self) -> syscall::UserNamespace {
        self.user_ns_handle.lock().clone()
    }

    fn current_proc_registry(&self) -> crate::ProcRegistry {
        self.namespaces.current_proc_registry()
    }

    fn proc_ns_ids(&self) -> crate::ProcNsIds {
        self.namespaces.proc_ns_ids()
    }

    /// Resolves the `ProcRegistry` backing `(base_dir, path)` if that path
    /// lands on a mounted `ProcFs`, falling back to this process's own PID
    /// namespace's `ProcRegistry`.
    fn proc_registry_for_path(&self, base_dir: &str, path: &str) -> crate::ProcRegistry {
        let target = if path.is_empty() {
            base_dir
        } else if path.starts_with('/') {
            path
        } else {
            base_dir
        };
        let fs = self.current_filesystem();
        if let Ok(resolved) = fs.resolve(target)
            && let crate::vfs::MountedFs::Proc(proc_fs) = resolved.fs()
        {
            return proc_fs.registry().clone();
        }
        self.current_proc_registry()
    }

    /// Returns a [`crate::ProcCaller`] translated into the PID namespace of
    /// whichever `ProcFs` `(base_dir, path)` targets so `/proc/self` resolves
    /// to this process even on an ancestor's `/proc` mount.
    fn caller_for_path(&self, base_dir: &str, path: &str, tid: NonZeroU32) -> crate::ProcCaller {
        let reg = self.proc_registry_for_path(base_dir, path);
        let ns_id = reg.pid_ns_id();
        if let Some((_, pid_in_ns)) = self.pid_chain.iter().find(|(ns, _)| ns.id() == ns_id) {
            let tid_in_ns = if tid == self.pid {
                pid_in_ns.get()
            } else {
                tid.get()
            };
            return crate::ProcCaller {
                pid: pid_in_ns.get(),
                tid: tid_in_ns,
            };
        }
        crate::ProcCaller {
            pid: self.pid.get(),
            tid: tid.get(),
        }
    }

    fn sync_proc_namespaces(&self) {
        let user_ns = self.current_user_ns();
        let ns_ids = self.proc_ns_ids();
        for (reg, pid_in_ns, _) in &self.proc_entries {
            reg.update_process(*pid_in_ns, |rec| {
                rec.user_ns = user_ns.clone();
                rec.ns_ids = ns_ids;
            });
        }
    }

    fn linux_memory(
        &self,
        stack_growth: Option<VirtRange>,
    ) -> LinuxMemory<'_, Space, ContainerBacking<'_, CpuImpl, Net, StorageImpl, VsockImpl, Space>>
    {
        LinuxMemory {
            space: &*self.space,
            user: self.user,
            stack_growth,
            shared_mem: Some(&self.shared_mem),
            shared_files: Some(self.container.shared_files()),
            swap: self.swap_pair(),
            backing: ContainerBacking { shared: self },
        }
    }

    fn record_fatal(&self, error: ProgramExecError) {
        let mut slot = self.fatal_error.lock();
        if slot.is_none() {
            *slot = Some(error);
        }
    }

    fn take_fatal(&self) -> Option<ProgramExecError> {
        self.fatal_error.lock().take()
    }

    fn pull_serial_into_peek(&self, max_bytes: usize) -> bool {
        let mut peek = self.serial_peek.lock();
        if !peek.is_empty() {
            return true;
        }
        let mut scratch = Vec::new();
        (self.read_serial)(
            &mut scratch,
            u32::try_from(max_bytes.max(1)).unwrap_or(u32::MAX),
        );
        if scratch.is_empty() {
            return false;
        }
        peek.extend_from_slice(&scratch);
        true
    }

    fn take_serial_peek(&self, limit: usize) -> Option<Bytes> {
        let mut peek = self.serial_peek.lock();
        if peek.is_empty() {
            let mut scratch = Vec::new();
            (self.read_serial)(&mut scratch, u32::try_from(limit).unwrap_or(u32::MAX));
            if scratch.is_empty() {
                return None;
            }
            peek.extend_from_slice(&scratch);
        }
        let take = peek.len().min(limit);
        let bytes = Bytes::copy_from_slice(&peek[..take]);
        peek.drain(..take);
        Some(bytes)
    }

    async fn wait_tasks_drained(&self) {
        loop {
            let mut waiter = self.tasks_drained.waiter();
            if self.running_tasks.load(Ordering::SeqCst) == 0 {
                return;
            }
            core::future::poll_fn(|cx| self.tasks_drained.poll_notified(cx, &mut waiter)).await;
        }
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, Space: UserSpace>
    LinuxShared<CpuImpl, Net, StorageImpl, VsockImpl, Space>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn current_rss_kib(&self) -> u64 {
        let mut cursor = self.user.start.raw() as u64;
        let end = self.user.end().raw() as u64;
        let mut bytes = 0u64;
        while cursor < end {
            let range = page_range(cursor, end - cursor);
            let Some(mapping) = self.space.mapping(range) else {
                break;
            };
            bytes = bytes.saturating_add(mapping.range.byte_len as u64);
            let next = mapping.range.end().raw() as u64;
            if next <= cursor {
                break;
            }
            cursor = next;
        }
        let kib = bytes.div_ceil(1024);
        self.peak_rss_kib.fetch_max(kib, Ordering::Relaxed).max(kib)
    }

    fn snapshot_usage(&self) -> syscall::CpuUsage {
        let tb = self.cpu.timebase();
        syscall::CpuUsage {
            user_nanos: tb.ticks_to_nanos(self.process_cpu_ticks.load(Ordering::Relaxed)),
            sys_nanos: tb.ticks_to_nanos(self.process_sys_ticks.load(Ordering::Relaxed)),
            max_rss_kib: self.current_rss_kib(),
        }
    }
}

/// Decrements [`LinuxShared::running_tasks`] after a spawned thread task has
/// finished [`drive_linux_thread`] and dropped its `Process`, `UserContext`
/// and `LinuxThreadPlatform`.
struct TaskDrainGuard<CpuImpl, Net, StorageImpl, VsockImpl, Space>(
    Arc<LinuxShared<CpuImpl, Net, StorageImpl, VsockImpl, Space>>,
)
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService;

impl<CpuImpl, Net, StorageImpl, VsockImpl, Space> Drop
    for TaskDrainGuard<CpuImpl, Net, StorageImpl, VsockImpl, Space>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn drop(&mut self) {
        if self.0.running_tasks.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.tasks_drained.notify_all();
        }
    }
}

/// Per-thread host state: per-thread DRBG stream and per-thread slice tick
/// counter (`CLOCK_THREAD_CPUTIME_ID`).
struct LinuxThreadPlatform<CpuImpl, Net, StorageImpl, VsockImpl, Space>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    shared: Arc<LinuxShared<CpuImpl, Net, StorageImpl, VsockImpl, Space>>,
    tid: NonZeroU32,
    entropy: crate::EntropyPool,
    thread_cpu_ticks: u64,
    thread_sys_ticks: u64,
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, Space>
    LinuxThreadPlatform<CpuImpl, Net, StorageImpl, VsockImpl, Space>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
    Space: UserSpace,
{
    fn new(
        shared: Arc<LinuxShared<CpuImpl, Net, StorageImpl, VsockImpl, Space>>,
        tid: NonZeroU32,
    ) -> Self {
        let personalization = shared.launched_instance.id().raw() ^ (u64::from(tid.get()) << 32);
        let entropy =
            crate::EntropyPool::derive(shared.runtime_state.root_entropy(), personalization);
        Self {
            shared,
            tid,
            entropy,
            thread_cpu_ticks: 0,
            thread_sys_ticks: 0,
        }
    }

    fn caller_for(&self, base_dir: &str, path: &str) -> crate::ProcCaller {
        self.shared.caller_for_path(base_dir, path, self.tid)
    }

    async fn refresh_proc_if_needed(&self, base_dir: &str, path: &str) {
        let fs = self.shared.current_filesystem();
        let target_path = if path.is_empty() {
            base_dir
        } else if path.starts_with('/') {
            path
        } else {
            base_dir
        };
        let resolved_proc = fs.resolve(target_path).ok().and_then(|res| match res.fs() {
            crate::vfs::MountedFs::Proc(proc_fs) => Some(proc_fs.registry().clone()),
            _ => None,
        });
        let touches_pseudo = resolved_proc.is_some()
            || path.starts_with("/proc")
            || path.starts_with("/sys")
            || path.starts_with("/dev")
            || base_dir.starts_with("/proc")
            || base_dir.starts_with("/sys");
        if !touches_pseudo {
            return;
        }
        self.shared.current_ipc().sysv_shm().refresh_proc();
        let cpu_count = self.shared.runtime_state.online_processor_count().max(1) as u32;
        let uptime_nanos = self
            .shared
            .runtime_state
            .uptime_nanos(self.shared.cpu.now().ticks());

        let cwd = self.shared.cwd_handle.lock().clone();
        let creds = self.shared.credentials_handle.lock().clone();
        let pgid = self.shared.proc_signals.pgid();
        let fds = snapshot_process_fds(&self.shared.descriptors_handle.lock());
        let initial_maps = self.shared.maps.lock().clone();
        let maps_snapshot = self.shared.maps_source.snapshot();
        let maps = build_live_proc_maps(
            &*self.shared.space,
            self.shared.user,
            &initial_maps,
            &maps_snapshot,
        );
        let ticks_ns = self
            .shared
            .cpu
            .timebase()
            .ticks_to_nanos(self.shared.process_cpu_ticks.load(Ordering::Relaxed));
        let utime_ticks = ticks_ns / 10_000_000;
        let space_stats = self.shared.exec_runtime.native_spaces.space_memory_stats();
        let user_ns = self.shared.current_user_ns();
        let ns_ids = self.shared.proc_ns_ids();
        let proc_mounts = fs.proc_mount_entries();

        for (reg, pid_in_ns, _) in &self.shared.proc_entries {
            reg.set_cpu_count(cpu_count);
            reg.set_uptime_nanos(uptime_nanos);
            reg.update_all_processes(|record| {
                if record.swap_space_id != 0
                    && let Some(&(_, rss, swap)) = space_stats
                        .iter()
                        .find(|&&(id, _, _)| id == record.swap_space_id)
                {
                    record.vm_rss_bytes = rss;
                    record.vm_swap_bytes = swap;
                }
            });
            reg.update_process(*pid_in_ns, |record| {
                record.cwd = cwd.clone();
                record.credentials = creds.clone();
                record.pgid = pgid;
                record.fds = fds.clone();
                record.utime_ticks = utime_ticks;
                record.user_ns = user_ns.clone();
                record.ns_ids = ns_ids;
                populate_proc_maps(record, maps.clone());
            });
        }

        let active_registry = resolved_proc.unwrap_or_else(|| self.shared.current_proc_registry());
        active_registry.set_cpu_count(cpu_count);
        active_registry.set_uptime_nanos(uptime_nanos);
        active_registry.set_mounts(proc_mounts);

        if !self.shared.current_net().is_root() {
            active_registry.set_net_snapshot(crate::NetNamespace::loopback_only_snapshot());
        } else if let Some(service) = self.shared.runtime_state.network_service() {
            let mut snapshot = crate::ContainerNetSnapshot::default();
            let (tcp_sockets, udp_sockets) = service.list_inet_sockets();
            snapshot.tcp_sockets = tcp_sockets;
            snapshot.udp_sockets = udp_sockets;
            if let Ok(mac) = service.mac_address(NetworkPortId::new(0)).await {
                let ipv4 = service
                    .list_addresses(NetworkPortId::new(0))
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(|cidr| (cidr.address().octets(), cidr.prefix_len()))
                    .collect();
                snapshot.interfaces.push(crate::NetIfSnapshot {
                    name: String::from("eth0"),
                    ifindex: 2,
                    mac: mac.octets(),
                    mtu: 1500,
                    flags: 0x1043, // IFF_UP | IFF_BROADCAST | IFF_RUNNING | IFF_MULTICAST
                    operstate: String::from("up"),
                    arp_type: 1, // ARPHRD_ETHER
                    ipv4,
                    rx_bytes: 0,
                    rx_packets: 0,
                    rx_errors: 0,
                    rx_dropped: 0,
                    tx_bytes: 0,
                    tx_packets: 0,
                    tx_errors: 0,
                    tx_dropped: 0,
                });
                if let Ok(routes) = service.list_routes(NetworkPortId::new(0)).await {
                    for route in routes {
                        let prefix = route.destination().prefix_len();
                        let mask = if prefix == 0 {
                            [0; 4]
                        } else {
                            (!0u32 << (32 - prefix.min(32))).to_be_bytes()
                        };
                        let gw = route.gateway().octets();
                        let mut flags = 0x0001u16; // RTF_UP
                        if gw != [0, 0, 0, 0] {
                            flags |= 0x0002; // RTF_GATEWAY
                        }
                        snapshot.routes.push(crate::NetRouteSnapshot {
                            iface: String::from("eth0"),
                            destination: route.destination().address().octets(),
                            gateway: gw,
                            mask,
                            flags,
                            metric: 0,
                            mtu: 1500,
                        });
                    }
                }
            }
            active_registry.set_net_snapshot(snapshot);
        }
    }

    fn recent_syslog_events(&self) -> Vec<triomphe::Arc<crate::TraceEvent>> {
        let filter = crate::TraceFilter {
            min_level: None,
            target_prefixes: crate::PrefixSet::from_prefixes(core::iter::empty())
                .expect("empty prefix set fits"),
        };
        if self.shared.grants.diagnostics_control.is_some() {
            return self
                .shared
                .runtime_state
                .recent(&crate::MachineObservation, &filter, 256);
        }
        let Some(cap) = self.shared.grants.trace_read.as_ref() else {
            return Vec::new();
        };
        match cap.scope() {
            crate::AuthorityScope::Own => self.shared.runtime_state.recent(
                &crate::OwnInstance::new(self.shared.launched_instance.id()),
                &filter,
                256,
            ),
            crate::AuthorityScope::Subtree(root) => self.shared.runtime_state.recent(
                &crate::SubtreeObservation::new(
                    root,
                    self.shared
                        .exec_runtime
                        .exec_context
                        .instance_registry
                        .clone(),
                ),
                &filter,
                256,
            ),
            crate::AuthorityScope::Machine => {
                self.shared
                    .runtime_state
                    .recent(&crate::MachineObservation, &filter, 256)
            }
        }
    }

    fn format_syslog_events(&self, min_ts: u64, max_len: usize) -> (Vec<u8>, Option<u64>) {
        use core::fmt::Write as _;
        let events = self.recent_syslog_events();
        let mut out = String::new();
        let mut last_ts = None;
        for event in events {
            if event.timestamp <= min_ts {
                continue;
            }
            let level = match event.level {
                crate::TraceLevel::Error => 3,
                crate::TraceLevel::Warn => 4,
                crate::TraceLevel::Info => 6,
                crate::TraceLevel::Debug | crate::TraceLevel::Trace => 7,
            };
            let secs = event.timestamp / 1_000_000_000;
            let usecs = (event.timestamp % 1_000_000_000) / 1_000;
            let mut line = String::new();
            let _ = write!(line, "<{level}>[{secs:5}.{usecs:06}] {}:", event.target);
            for field in &event.fields {
                let _ = match &field.value {
                    crate::TraceValue::Boolean(v) => write!(line, " {}={v}", field.key),
                    crate::TraceValue::Signed64(v) => write!(line, " {}={v}", field.key),
                    crate::TraceValue::Unsigned64(v) => write!(line, " {}={v}", field.key),
                    crate::TraceValue::Float64(v) => write!(line, " {}={v}", field.key),
                    crate::TraceValue::Text(v) => write!(line, " {}={v}", field.key),
                    crate::TraceValue::Blob(v) => write!(line, " {}=<{}B>", field.key, v.len()),
                };
            }
            line.push('\n');
            if out.len().saturating_add(line.len()) > max_len {
                if out.is_empty() && max_len > 0 {
                    let cut = line.floor_char_boundary(max_len);
                    out.push_str(&line[..cut]);
                    last_ts = Some(event.timestamp);
                }
                break;
            }
            out.push_str(&line);
            last_ts = Some(event.timestamp);
        }
        (out.into_bytes(), last_ts)
    }
}

fn process_comm_from_exe(exe: &str) -> String {
    let base = exe.rsplit('/').next().unwrap_or(exe);
    let base = if base.is_empty() { "linux" } else { base };
    base.chars().take(15).collect()
}

fn snapshot_process_fds<Net: ComponentHostNetwork, VsockImpl: crate::ComponentVsockService>(
    descriptors: &Descriptors<LinuxResources<Net, VsockImpl>>,
) -> Vec<crate::ProcFdEntry> {
    let mut out = Vec::new();
    for (idx, slot) in descriptors.entries.iter().enumerate() {
        let Some(entry) = slot else {
            continue;
        };
        let target = match &entry.descriptor {
            helios_unix::FileDescriptor::Stdin { .. }
            | helios_unix::FileDescriptor::Stdout
            | helios_unix::FileDescriptor::Stderr => String::from("/dev/console"),
            helios_unix::FileDescriptor::File(open) => open.node().path.clone(),
            helios_unix::FileDescriptor::Preopen { descriptor, .. } => descriptor.path.clone(),
            helios_unix::FileDescriptor::PipeRead { inode, .. } => {
                alloc::format!("pipe:[{}]", inode.attrs().ino)
            }
            helios_unix::FileDescriptor::PipeWrite { inode, .. } => {
                alloc::format!("pipe:[{}]", inode.attrs().ino)
            }
            helios_unix::FileDescriptor::FifoRead(r) => {
                alloc::format!("pipe:[{}]", r.inode().attrs().ino)
            }
            helios_unix::FileDescriptor::FifoWrite(w) => {
                alloc::format!("pipe:[{}]", w.inode().attrs().ino)
            }
            helios_unix::FileDescriptor::FifoReadWrite(rw) => {
                alloc::format!("pipe:[{}]", rw.inode().attrs().ino)
            }
            helios_unix::FileDescriptor::PseudoDevice(dev) => String::from(dev.kind.default_path()),
            helios_unix::FileDescriptor::NullDevice => String::from("/dev/null"),
            helios_unix::FileDescriptor::PtyMaster(_) => String::from("/dev/ptmx"),
            helios_unix::FileDescriptor::PtySlave(s) => alloc::format!("/dev/pts/{}", s.index()),
            helios_unix::FileDescriptor::Socket(_) => alloc::format!("socket:[{idx}]"),
            helios_unix::FileDescriptor::Event(_) => String::from("anon_inode:[eventfd]"),
            helios_unix::FileDescriptor::Timer(_) => String::from("anon_inode:[timerfd]"),
            helios_unix::FileDescriptor::Signal(_) => String::from("anon_inode:[signalfd]"),
            helios_unix::FileDescriptor::PidFd(_) => String::from("anon_inode:[pidfd]"),
            helios_unix::FileDescriptor::NsFd(nsfd) => {
                alloc::format!("{}:[{}]", nsfd.kind().proc_name(), nsfd.id())
            }
            helios_unix::FileDescriptor::Epoll(_) => String::from("anon_inode:[eventpoll]"),
            helios_unix::FileDescriptor::Inotify(_) => String::from("anon_inode:inotify"),
        };
        let pos = match &entry.descriptor {
            helios_unix::FileDescriptor::File(open) => {
                open.try_lock_position().map_or(0, |p| p.get())
            }
            _ => 0,
        };
        out.push(crate::ProcFdEntry {
            fd: idx as i32,
            target,
            pos,
            flags: u32::from(entry.fdflags()),
            mnt_id: 1,
        });
    }
    out
}

struct ProcProcessGuard<S: crate::Storage> {
    entries: Vec<(crate::ProcRegistry, u32)>,
    ns_registry: crate::NamespaceRegistry<S>,
    pid_chain: Vec<(syscall::PidNamespace, NonZeroU32)>,
}

impl<S: crate::Storage> Drop for ProcProcessGuard<S> {
    fn drop(&mut self) {
        for (registry, pid) in &self.entries {
            registry.unregister_process(*pid);
        }
        self.ns_registry.unregister_process_set(&self.pid_chain);
    }
}

struct ProcThreadGuard {
    entries: Vec<(crate::ProcRegistry, u32)>,
    tid: u32,
}

impl Drop for ProcThreadGuard {
    fn drop(&mut self) {
        for (registry, pid) in &self.entries {
            registry.unregister_thread(*pid, self.tid);
        }
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, Space: UserSpace> Stdio
    for LinuxThreadPlatform<CpuImpl, Net, StorageImpl, VsockImpl, Space>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    async fn write(&mut self, stream: Stream, bytes: &[u8]) -> Result<usize, WriteError> {
        let kind = match stream {
            Stream::Stdout => crate::ComponentOutputStreamKind::Stdout,
            Stream::Stderr => crate::ComponentOutputStreamKind::Stderr,
        };
        let writer = match self
            .shared
            .output_mode
            .sink(kind, self.shared.launched_instance.id())
        {
            // The terminal is the one destination the stream reaches on
            // the process's own authority; a channel or a log belongs to
            // whoever routed the stream there.
            crate::ComponentOutputSink::Local(crate::LocalOutputSink::Serial(_))
                if self.shared.grants.terminal_output.is_none() =>
            {
                return Err(WriteError::Denied);
            }
            crate::ComponentOutputSink::Local(local) => loop {
                // Zero means another processor owns the debug UART now:
                // offer the same bytes again after a yield.
                let taken = local.write(
                    &self.shared.cpu,
                    &self.shared.runtime_state,
                    self.shared.write_serial,
                    bytes,
                );
                if taken != 0 || bytes.is_empty() {
                    return Ok(taken);
                }
                crate::yield_now().await;
            },
            crate::ComponentOutputSink::Child(writer) => writer.clone(),
            crate::ComponentOutputSink::File(_) => {
                debug_assert!(
                    false,
                    "Linux processes hold files in their descriptor table, not output_mode"
                );
                tracing::error!("Linux write reached a file-backed output sink");
                return Err(WriteError::Io);
            }
        };
        match writer.write(Bytes::copy_from_slice(bytes)).await {
            Ok(()) => Ok(bytes.len()),
            Err(crate::ClosedPeer) => Err(WriteError::Io),
        }
    }

    fn try_write(&mut self, stream: Stream, bytes: &[u8]) -> Result<usize, WriteError> {
        let kind = match stream {
            Stream::Stdout => crate::ComponentOutputStreamKind::Stdout,
            Stream::Stderr => crate::ComponentOutputStreamKind::Stderr,
        };
        match self
            .shared
            .output_mode
            .sink(kind, self.shared.launched_instance.id())
        {
            crate::ComponentOutputSink::Local(crate::LocalOutputSink::Serial(_))
                if self.shared.grants.terminal_output.is_none() =>
            {
                Err(WriteError::Denied)
            }
            crate::ComponentOutputSink::Local(local) => {
                let taken = local.write(
                    &self.shared.cpu,
                    &self.shared.runtime_state,
                    self.shared.write_serial,
                    bytes,
                );
                if taken == 0 && !bytes.is_empty() {
                    Err(WriteError::WouldBlock)
                } else {
                    Ok(taken)
                }
            }
            crate::ComponentOutputSink::Child(writer) => {
                match writer.try_write(Bytes::copy_from_slice(bytes)) {
                    TryWrite::Written => Ok(bytes.len()),
                    TryWrite::Closed => Err(WriteError::Io),
                    TryWrite::Full(_) => Err(WriteError::WouldBlock),
                }
            }
            crate::ComponentOutputSink::File(_) => {
                debug_assert!(
                    false,
                    "Linux processes hold files in their descriptor table, not output_mode"
                );
                tracing::error!("Linux try_write reached a file-backed output sink");
                Err(WriteError::Io)
            }
        }
    }

    async fn read_input(&mut self, limit: usize) -> Result<Bytes, Denied> {
        Ok(match self.shared.output_mode.stdin_route() {
            crate::ComponentInputRoute::Serial if self.shared.grants.terminal_input.is_none() => {
                return Err(Denied);
            }
            crate::ComponentInputRoute::Serial => loop {
                let wait = self.shared.write_serial.wait_for_debug_serial_input();
                if let Some(bytes) = self.shared.take_serial_peek(limit) {
                    break bytes;
                }
                wait.await;
            },
            crate::ComponentInputRoute::Closed => Bytes::new(),
            crate::ComponentInputRoute::File(_) => {
                debug_assert!(
                    false,
                    "Linux processes hold files in their descriptor table, not output_mode"
                );
                tracing::error!("Linux read_input reached a file-backed input route");
                Bytes::new()
            }
            crate::ComponentInputRoute::Child(stdin_rx) => {
                stdin_rx.read_limit(limit).await.unwrap_or_default()
            }
        })
    }

    fn try_read_input(&mut self, limit: usize) -> StdinTryRead {
        match self.shared.output_mode.stdin_route() {
            crate::ComponentInputRoute::Serial if self.shared.grants.terminal_input.is_none() => {
                StdinTryRead::Denied
            }
            crate::ComponentInputRoute::Serial => match self.shared.take_serial_peek(limit) {
                Some(bytes) => StdinTryRead::Ready(bytes),
                None => StdinTryRead::WouldBlock,
            },
            crate::ComponentInputRoute::Closed => StdinTryRead::Eof,
            crate::ComponentInputRoute::File(_) => {
                debug_assert!(
                    false,
                    "Linux processes hold files in their descriptor table, not output_mode"
                );
                tracing::error!("Linux try_read_input reached a file-backed input route");
                StdinTryRead::Eof
            }
            crate::ComponentInputRoute::Child(stdin_rx) => match stdin_rx.try_read_limit(limit) {
                TryRead::Ready(bytes) => StdinTryRead::Ready(bytes),
                TryRead::Eof => StdinTryRead::Eof,
                TryRead::Pending => StdinTryRead::WouldBlock,
            },
        }
    }

    fn stdin_ready_mask(&self) -> u32 {
        match self.shared.output_mode.stdin_route() {
            crate::ComponentInputRoute::Serial if self.shared.grants.terminal_input.is_none() => {
                READY_ERR
            }
            crate::ComponentInputRoute::Serial => {
                if self.shared.pull_serial_into_peek(4096) {
                    READY_IN
                } else {
                    0
                }
            }
            crate::ComponentInputRoute::Closed => READY_IN | READY_HUP,
            crate::ComponentInputRoute::File(_) => {
                debug_assert!(
                    false,
                    "Linux processes hold files in their descriptor table, not output_mode"
                );
                tracing::error!("Linux stdin_ready_mask reached a file-backed input route");
                READY_ERR
            }
            crate::ComponentInputRoute::Child(stdin_rx) => {
                (if stdin_rx.has_buffered_data() {
                    READY_IN
                } else {
                    0
                }) | (if stdin_rx.is_writer_closed() {
                    READY_HUP
                } else {
                    0
                })
            }
        }
    }

    async fn wait_stdin_ready(&self) {
        match self.shared.output_mode.stdin_route() {
            crate::ComponentInputRoute::Serial if self.shared.grants.terminal_input.is_none() => {}
            crate::ComponentInputRoute::Serial => loop {
                let wait = self.shared.write_serial.wait_for_debug_serial_input();
                if self.shared.pull_serial_into_peek(4096) {
                    return;
                }
                wait.await;
            },
            crate::ComponentInputRoute::Closed | crate::ComponentInputRoute::File(_) => {}
            crate::ComponentInputRoute::Child(stdin_rx) => {
                let mut wait = stdin_rx.wait_state();
                core::future::poll_fn(|cx| stdin_rx.poll_readable(cx, &mut wait)).await;
            }
        }
    }

    fn stdout_ready_mask(&self, stream: Stream) -> u32 {
        let kind = match stream {
            Stream::Stdout => crate::ComponentOutputStreamKind::Stdout,
            Stream::Stderr => crate::ComponentOutputStreamKind::Stderr,
        };
        match self
            .shared
            .output_mode
            .sink(kind, self.shared.launched_instance.id())
        {
            crate::ComponentOutputSink::Local(crate::LocalOutputSink::Serial(_))
                if self.shared.grants.terminal_output.is_none() =>
            {
                READY_ERR
            }
            crate::ComponentOutputSink::Local(_) => READY_OUT,
            crate::ComponentOutputSink::Child(writer) => {
                if writer.is_reader_closed() {
                    READY_ERR
                } else if writer.is_writable() {
                    READY_OUT
                } else {
                    0
                }
            }
            crate::ComponentOutputSink::File(_) => {
                debug_assert!(
                    false,
                    "Linux processes hold files in their descriptor table, not output_mode"
                );
                tracing::error!("Linux stdout_ready_mask reached a file-backed output sink");
                READY_ERR
            }
        }
    }
}

fn node_kind_to_component(kind: NodeKind) -> ComponentFsNodeKind {
    match kind {
        NodeKind::Directory => ComponentFsNodeKind::Directory,
        NodeKind::File => ComponentFsNodeKind::File,
        NodeKind::Symlink => ComponentFsNodeKind::Symlink,
        NodeKind::CharacterDevice => ComponentFsNodeKind::CharacterDevice,
        NodeKind::BlockDevice => ComponentFsNodeKind::BlockDevice,
        NodeKind::Fifo => ComponentFsNodeKind::Fifo,
        NodeKind::Socket => ComponentFsNodeKind::Socket,
    }
}

fn join_synthetic_etc_path(base_dir: &str, path: &str) -> Option<(String, bool)> {
    // Reject `..` components so `/nonexistent/../etc/hosts` cannot lexically
    // collapse onto a synthetic `/etc` entry.
    if path.split('/').any(|seg| seg == "..") {
        return None;
    }
    let trailing_slash = path.ends_with('/');
    let combined = if path.starts_with('/') {
        String::from(path)
    } else if base_dir.ends_with('/') {
        alloc::format!("{base_dir}{path}")
    } else {
        alloc::format!("{base_dir}/{path}")
    };
    Some((combined, trailing_slash))
}

fn synthetic_etc_open<StorageImpl: crate::Storage>(
    container: &crate::LinuxContainer<StorageImpl>,
    base_dir: &str,
    path: &str,
    servers: &[crate::NetworkIpAddress],
    request: OpenRequest,
) -> Result<FsDescriptor, FsError> {
    let Some((combined, trailing_slash)) = join_synthetic_etc_path(base_dir, path) else {
        return Err(FsError::NoEntry);
    };
    if container.synthetic_etc_file(&combined, servers).is_none() {
        return Err(FsError::NoEntry);
    }
    if trailing_slash || request.directory {
        return Err(FsError::NotDirectory);
    }
    if request.create && request.exclusive {
        return Err(FsError::Exists);
    }
    if request.write || request.truncate {
        return Err(FsError::ReadOnly);
    }
    let mut flags = FsDescriptorFlags::empty();
    if request.read {
        flags |= FsDescriptorFlags::READ;
    }
    Ok(FsDescriptor {
        path: combined,
        kind: ComponentFsNodeKind::File,
        flags,
        identity: None,
        mount: None,
        open: None,
        drm: crate::vfs::DrmAttachment::NONE,
        close_watch: None,
    })
}

fn synthetic_etc_stat_lookup<StorageImpl: crate::Storage>(
    container: &crate::LinuxContainer<StorageImpl>,
    base_dir: &str,
    path: &str,
    servers: &[crate::NetworkIpAddress],
) -> Result<(FileStat, String), FsError> {
    let Some((combined, trailing_slash)) = join_synthetic_etc_path(base_dir, path) else {
        return Err(FsError::NoEntry);
    };
    let Some(bytes) = container.synthetic_etc_file(&combined, servers) else {
        return Err(FsError::NoEntry);
    };
    if trailing_slash {
        return Err(FsError::NotDirectory);
    }
    Ok((synthetic_etc_stat(&combined, bytes.len() as u64), combined))
}

fn synthetic_etc_access_lookup<StorageImpl: crate::Storage>(
    container: &crate::LinuxContainer<StorageImpl>,
    base_dir: &str,
    path: &str,
    servers: &[crate::NetworkIpAddress],
    check: AccessCheck,
) -> Result<(), FsError> {
    let Some((combined, trailing_slash)) = join_synthetic_etc_path(base_dir, path) else {
        return Err(FsError::NoEntry);
    };
    if container.synthetic_etc_file(&combined, servers).is_none() {
        return Err(FsError::NoEntry);
    }
    if trailing_slash {
        return Err(FsError::NotDirectory);
    }
    if check.write {
        return Err(FsError::ReadOnly);
    }
    if check.exec {
        return Err(FsError::NotPermitted);
    }
    Ok(())
}

fn synthetic_etc_stat(path: &str, size: u64) -> FileStat {
    let ino = if path.ends_with("/resolv.conf") { 1 } else { 2 };
    FileStat {
        dev: u64::MAX,
        ino,
        kind: NodeKind::File,
        permissions: 0o444,
        nlink: 1,
        uid: 0,
        gid: 0,
        rdev: 0,
        size,
        access_nanos: 0,
        modified_nanos: 0,
        status_nanos: 0,
    }
}

fn container_info_to_stat(info: &crate::ContainerNodeInfo) -> FileStat {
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

fn synthetic_tmpfs_stat(read_only: bool) -> syscall::FsStat {
    let machine = crate::machine_memory();
    let total_blocks = (machine.usable_bytes as u64) / 4096;
    let free_blocks = if read_only {
        0
    } else {
        (machine.free_bytes as u64) / 4096
    };
    let mut flags = syscall::ST_VALID | syscall::ST_NOSUID | syscall::ST_NODEV;
    if read_only {
        flags |= syscall::ST_RDONLY;
    }
    syscall::FsStat {
        f_type: syscall::TMPFS_MAGIC,
        f_bsize: 4096,
        f_blocks: total_blocks.max(1),
        f_bfree: free_blocks,
        f_bavail: free_blocks,
        f_files: 65_536,
        f_ffree: if read_only { 0 } else { 65_500 },
        f_fsid: [0x4845_4c49, 0x4f53_544d],
        f_namelen: 255,
        f_frsize: 4096,
        f_flags: flags,
    }
}

fn container_resolved_fs_stat<S: crate::Storage>(
    resolved: &crate::ContainerResolved<S>,
) -> syscall::FsStat {
    let f_type = match resolved.fs().kind_name() {
        "btrfs" => syscall::BTRFS_SUPER_MAGIC,
        "memory" => syscall::TMPFS_MAGIC,
        "erofs" | "boot" => syscall::EROFS_SUPER_MAGIC_V1,
        "host" => syscall::V9FS_MAGIC,
        "overlay" | "root" => syscall::OVERLAYFS_SUPER_MAGIC,
        "proc" => syscall::PROC_SUPER_MAGIC,
        "sysfs" => syscall::SYSFS_MAGIC,
        _ => syscall::TMPFS_MAGIC,
    };
    let read_only = !resolved
        .authority_rights()
        .contains(crate::DirectoryAuthorityRights::WRITE)
        || resolved.flags().contains(crate::MountFlags::READ_ONLY);
    let mut flags = syscall::ST_VALID;
    if read_only {
        flags |= syscall::ST_RDONLY;
    }
    if resolved.flags().contains(crate::MountFlags::NO_SUID) {
        flags |= syscall::ST_NOSUID;
    }
    if resolved.flags().contains(crate::MountFlags::NO_DEV) {
        flags |= syscall::ST_NODEV;
    }
    if !resolved
        .authority_rights()
        .contains(crate::DirectoryAuthorityRights::EXECUTE)
    {
        flags |= syscall::ST_NOEXEC;
    }
    let machine = crate::machine_memory();
    let total_blocks = ((machine.usable_bytes as u64) / 4096).max(1);
    let free_blocks = if read_only {
        0
    } else {
        (machine.free_bytes as u64) / 4096
    };
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in resolved.mount_point().as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    syscall::FsStat {
        f_type,
        f_bsize: 4096,
        f_blocks: total_blocks,
        f_bfree: free_blocks,
        f_bavail: free_blocks,
        f_files: 65_536,
        f_ffree: if read_only { 0 } else { 65_500 },
        f_fsid: [hash as i32, (hash >> 32) as i32],
        f_namelen: 255,
        f_frsize: 4096,
        f_flags: flags,
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, Space: UserSpace> Tty
    for LinuxThreadPlatform<CpuImpl, Net, StorageImpl, VsockImpl, Space>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn is_tty(&self, stream: TtyStream) -> bool {
        self.shared.tty.lock().is_tty(stream)
    }

    fn get_termios(&self, stream: TtyStream) -> Result<Termios, TtyError> {
        let state = self.shared.tty.lock();
        if !state.is_tty(stream) {
            return Err(TtyError::NotTty);
        }
        Ok(state.termios)
    }

    fn set_termios(
        &mut self,
        stream: TtyStream,
        termios: Termios,
        action: TermiosAction,
    ) -> Result<(), TtyError> {
        let mut state = self.shared.tty.lock();
        if !state.is_tty(stream) {
            return Err(TtyError::NotTty);
        }
        if self.shared.grants.tty_control.is_none() {
            return Err(TtyError::Denied);
        }
        state.termios = termios;
        drop(state);
        if action == TermiosAction::Flush {
            self.shared.serial_peek.lock().clear();
        }
        Ok(())
    }

    fn get_winsize(&self, stream: TtyStream) -> Result<Winsize, TtyError> {
        let state = self.shared.tty.lock();
        if !state.is_tty(stream) {
            return Err(TtyError::NotTty);
        }
        Ok(state.winsize)
    }

    fn set_winsize(&mut self, stream: TtyStream, winsize: Winsize) -> Result<(), TtyError> {
        let mut state = self.shared.tty.lock();
        if !state.is_tty(stream) {
            return Err(TtyError::NotTty);
        }
        if self.shared.grants.tty_control.is_none() {
            return Err(TtyError::Denied);
        }
        state.winsize = winsize;
        Ok(())
    }

    fn controlling_pty(&self) -> Option<helios_unix::PtySlave> {
        self.shared.tty.lock().controlling_pty.clone()
    }

    fn set_controlling_pty(&mut self, pty: Option<helios_unix::PtySlave>) {
        self.shared.tty.lock().controlling_pty = pty;
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, Space: UserSpace>
    Filesystem<LinuxResources<Net, VsockImpl>>
    for LinuxThreadPlatform<CpuImpl, Net, StorageImpl, VsockImpl, Space>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn file_access(&self, file: &FsDescriptor) -> FileAccess {
        let read = file.flags.contains(FsDescriptorFlags::READ);
        let write = file.flags.contains(FsDescriptorFlags::WRITE);
        match (read, write) {
            (true, true) => FileAccess::ReadWrite,
            (true, false) => FileAccess::ReadOnly,
            (false, true) => FileAccess::WriteOnly,
            (false, false) => FileAccess::PathOnly,
        }
    }

    fn file_is_directory(&self, file: &FsDescriptor) -> bool {
        file.kind == ComponentFsNodeKind::Directory
    }

    fn file_path<'a>(&self, file: &'a FsDescriptor) -> Option<&'a str> {
        Some(&file.path)
    }

    fn can_exec_file(&self, file: &FsDescriptor) -> bool {
        if let Some(id) = file.identity
            && self.shared.container.memfds().owns_identity(id)
        {
            return true;
        }
        self.shared.current_filesystem().can_exec(&file.path)
    }

    fn same_file(&self, a: &FsDescriptor, b: &FsDescriptor) -> bool {
        match (a.identity, b.identity) {
            (Some(ia), Some(ib)) => ia == ib,
            _ => a.path == b.path,
        }
    }

    fn has_synthetic_dev_fallback(&self) -> bool {
        false
    }

    async fn open_descriptor(
        &mut self,
        base: Option<&FsDescriptor>,
        cwd: &str,
        path: &str,
        request: OpenRequest,
        creds: &syscall::Credentials,
    ) -> Result<Option<OpenOutcome<LinuxResources<Net, VsockImpl>>>, syscall::FsOpError> {
        let base_dir = base.map_or(cwd, |f| f.path.as_str());
        self.refresh_proc_if_needed(base_dir, path).await;
        let now = self.shared.clock.lock().system_time_nanos();
        let payer = self.shared.launched_instance.storage_payer();
        let caller = self.caller_for(base_dir, path);
        let fs = self.shared.current_filesystem();
        let opened = alloc::boxed::Box::pin(fs.open_descriptor_at(
            base_dir,
            path,
            request,
            creds,
            Some(caller),
            now,
            &payer,
        ))
        .await;
        match opened {
            Ok(crate::ContainerOpenOutcome::Node {
                info,
                container_path,
                mount_hold,
            }) => {
                let mut flags = FsDescriptorFlags::empty();
                if request.read {
                    flags |= FsDescriptorFlags::READ;
                }
                if request.write {
                    flags |= FsDescriptorFlags::WRITE;
                }
                if request.sync {
                    flags |= FsDescriptorFlags::FILE_INTEGRITY_SYNC;
                }
                if request.dsync {
                    flags |= FsDescriptorFlags::DATA_INTEGRITY_SYNC;
                }
                if info.metadata.kind == NodeKind::Directory {
                    flags |= FsDescriptorFlags::MUTATE_DIRECTORY;
                }
                let desc = FsDescriptor {
                    path: container_path,
                    kind: node_kind_to_component(info.metadata.kind),
                    flags,
                    identity: Some(crate::vfs::object_identity(&info.metadata)),
                    mount: mount_hold,
                    open: None,
                    drm: crate::vfs::DrmAttachment::NONE,
                    close_watch: None,
                };
                Ok(Some(OpenOutcome::Descriptor(
                    helios_unix::FileDescriptor::File(helios_unix::OpenFile::new(desc)),
                )))
            }
            Ok(crate::ContainerOpenOutcome::PseudoDevice(dev)) => Ok(Some(
                OpenOutcome::Descriptor(helios_unix::FileDescriptor::PseudoDevice(dev)),
            )),
            Ok(crate::ContainerOpenOutcome::ControllingTty {
                is_console,
                dev,
                ino,
                uid,
                gid,
                mode,
            }) => {
                let has_rights = self.shared.grants.terminal_input.is_some()
                    || self.shared.grants.terminal_output.is_some();
                let tty = self.shared.tty.lock();
                let has_stdio_tty = has_rights
                    && (tty.stdin_tty || (is_console && (tty.stdout_tty || tty.stderr_tty)));
                drop(tty);
                let fallback = if has_stdio_tty {
                    let kind = if is_console {
                        helios_unix::PseudoDeviceKind::Console
                    } else {
                        helios_unix::PseudoDeviceKind::Tty
                    };
                    let mut p = helios_unix::PseudoDevice::new(kind, request.read, request.write);
                    p.dev = dev;
                    p.ino = ino;
                    p.uid = uid;
                    p.gid = gid;
                    p.mode = mode;
                    Some(helios_unix::FileDescriptor::PseudoDevice(p))
                } else {
                    None
                };
                Ok(Some(OpenOutcome::ControllingTty { fallback }))
            }
            Ok(crate::ContainerOpenOutcome::PtyMaster(master)) => Ok(Some(
                OpenOutcome::Descriptor(helios_unix::FileDescriptor::PtyMaster(master)),
            )),
            Ok(crate::ContainerOpenOutcome::PtySlave { slave, noctty }) => {
                Ok(Some(OpenOutcome::PtySlave { slave, noctty }))
            }
            Ok(crate::ContainerOpenOutcome::FifoRead(reader)) => Ok(Some(OpenOutcome::Descriptor(
                helios_unix::FileDescriptor::FifoRead(reader),
            ))),
            Ok(crate::ContainerOpenOutcome::FifoWrite(writer)) => Ok(Some(
                OpenOutcome::Descriptor(helios_unix::FileDescriptor::FifoWrite(writer)),
            )),
            Ok(crate::ContainerOpenOutcome::FifoReadWrite(rw)) => Ok(Some(
                OpenOutcome::Descriptor(helios_unix::FileDescriptor::FifoReadWrite(rw)),
            )),
            Ok(crate::ContainerOpenOutcome::ProcFd { pid, fd, .. }) => {
                if pid == caller.pid {
                    Ok(Some(OpenOutcome::ReopenFd { fd }))
                } else if let Some(memfd_id) =
                    self.shared.container.memfds().lookup_process_fd(pid, fd)
                {
                    let target_uid = self
                        .shared
                        .proc_registry_for_path(base_dir, path)
                        .process(pid)
                        .map(|rec| rec.credentials.user.effective);
                    let allowed = target_uid.is_some_and(|uid| {
                        creds.user.effective == uid
                            || creds.capabilities.has_effective(syscall::CAP_DAC_OVERRIDE)
                    });
                    if !allowed {
                        return Err(syscall::FsOpError::Fs(FsError::NotPermitted));
                    }
                    let (id, memfd_path, handle) = self
                        .shared
                        .container
                        .memfds()
                        .reopen(memfd_id, request, creds, now)?;
                    let mut flags = FsDescriptorFlags::empty();
                    if request.read {
                        flags |= FsDescriptorFlags::READ;
                    }
                    if request.write {
                        flags |= FsDescriptorFlags::WRITE;
                    }
                    let desc = FsDescriptor {
                        path: memfd_path,
                        kind: ComponentFsNodeKind::File,
                        flags,
                        identity: Some(id),
                        mount: None,
                        open: None,
                        drm: crate::vfs::DrmAttachment::NONE,
                        close_watch: None,
                    };
                    Ok(Some(OpenOutcome::Descriptor(
                        helios_unix::FileDescriptor::File(helios_unix::OpenFile::with_memfd_hold(
                            desc,
                            handle.acquire_hold(),
                        )),
                    )))
                } else {
                    Err(syscall::FsOpError::PermissionDenied)
                }
            }
            Ok(crate::ContainerOpenOutcome::NsFd(nsfd)) => Ok(Some(OpenOutcome::Descriptor(
                helios_unix::FileDescriptor::NsFd(nsfd),
            ))),
            Ok(crate::ContainerOpenOutcome::DrmRenderNode {
                dev,
                ino,
                uid,
                gid,
                mode,
            }) => {
                let Some(gpu_cap) = self.shared.grants.gpu_open else {
                    return Err(syscall::FsOpError::Fs(FsError::NotPermitted));
                };
                let Some(service) = self.shared.runtime_state.gpu3d_service() else {
                    return Err(syscall::FsOpError::NoDevice);
                };
                let session = service
                    .open(gpu_cap)
                    .map_err(|_| syscall::FsOpError::NoDevice)?;
                let node = crate::drm::DrmRenderNode::new(session, dev, ino, uid, gid, mode);
                let mut flags = FsDescriptorFlags::empty();
                if request.read {
                    flags |= FsDescriptorFlags::READ;
                }
                if request.write {
                    flags |= FsDescriptorFlags::WRITE;
                }
                let desc = drm_fs_descriptor(
                    "/dev/dri/renderD128",
                    crate::drm::DrmFd::RenderNode(node),
                    flags,
                );
                Ok(Some(OpenOutcome::Descriptor(
                    helios_unix::FileDescriptor::File(helios_unix::OpenFile::new(desc)),
                )))
            }
            Err(syscall::FsOpError::Fs(FsError::NoEntry)) => {
                let servers = self
                    .shared
                    .runtime_state
                    .network_service()
                    .map(|service| service.dns_servers())
                    .unwrap_or_default();
                let desc =
                    synthetic_etc_open(&self.shared.container, base_dir, path, &servers, request)?;
                Ok(Some(OpenOutcome::Descriptor(
                    helios_unix::FileDescriptor::File(helios_unix::OpenFile::new(desc)),
                )))
            }
            Err(error) => Err(error),
        }
    }

    fn file_lock_key(&self, file: &FsDescriptor) -> Option<helios_unix::FileLockKey> {
        if let Some(id) = file.identity {
            Some(helios_unix::FileLockKey {
                dev: id.domain().raw(),
                ino: id.local(),
            })
        } else {
            let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
            for &b in file.path.as_bytes() {
                hash ^= u64::from(b);
                hash = hash.wrapping_mul(0x0100_0000_01b3);
            }
            Some(helios_unix::FileLockKey {
                dev: u64::MAX,
                ino: hash,
            })
        }
    }

    async fn statfs_path(
        &self,
        base: Option<&FsDescriptor>,
        cwd: &str,
        path: &str,
        creds: &syscall::Credentials,
    ) -> Result<syscall::FsStat, syscall::FsOpError> {
        let effective_cwd = match base {
            Some(dir) => dir.path.as_str(),
            None => cwd,
        };
        let fs = self.shared.current_filesystem();
        let caller = self.caller_for(effective_cwd, path);
        match fs
            .walk_path_for_caller(effective_cwd, path, true, creds, Some(caller))
            .await
        {
            Ok((resolved, _)) => Ok(container_resolved_fs_stat(&resolved)),
            Err(syscall::FsOpError::Fs(FsError::NoEntry)) => {
                let servers = self
                    .shared
                    .runtime_state
                    .network_service()
                    .map(|service| service.dns_servers())
                    .unwrap_or_default();
                if synthetic_etc_stat_lookup(&self.shared.container, effective_cwd, path, &servers)
                    .is_ok()
                {
                    Ok(synthetic_tmpfs_stat(true))
                } else {
                    Err(syscall::FsOpError::Fs(FsError::NoEntry))
                }
            }
            Err(err) => Err(err),
        }
    }

    async fn statfs_file(
        &self,
        file: &FsDescriptor,
    ) -> Result<syscall::FsStat, syscall::FsOpError> {
        if let Some(drm) = file.drm.as_ref() {
            let magic = match drm {
                crate::drm::DrmFd::RenderNode(_) => syscall::TMPFS_MAGIC,
                _ => syscall::ANON_INODE_FS_MAGIC,
            };
            return Ok(syscall::FsStat::synthetic_virtual(magic));
        }
        if let Some(id) = file.identity
            && self.shared.container.memfds().owns_identity(id)
        {
            return Ok(syscall::FsStat::synthetic_virtual(syscall::TMPFS_MAGIC));
        }
        let fs = self.shared.current_filesystem();
        match fs.resolve(&file.path) {
            Ok(resolved) => Ok(container_resolved_fs_stat(&resolved)),
            Err(_) => Ok(synthetic_tmpfs_stat(
                !file.flags.contains(FsDescriptorFlags::WRITE),
            )),
        }
    }

    async fn sync_all(&self) -> Result<(), syscall::FsOpError> {
        let fs = self.shared.current_filesystem();
        for mount in fs.mounts() {
            if mount
                .authority_rights()
                .contains(crate::DirectoryAuthorityRights::WRITE)
                && !mount.flags().contains(crate::MountFlags::READ_ONLY)
            {
                let _ = fs.sync(mount.target(), false).await;
            }
        }
        Ok(())
    }

    async fn sync_fs(&self, file: &FsDescriptor) -> Result<(), syscall::FsOpError> {
        if let Some(id) = file.identity
            && self.shared.container.memfds().owns_identity(id)
        {
            return Ok(());
        }
        let fs = self.shared.current_filesystem();
        match fs.sync(&file.path, false).await {
            Ok(()) | Err(syscall::FsOpError::Fs(FsError::ReadOnly | FsError::Unsupported)) => {
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    async fn open(
        &mut self,
        base: Option<&FsDescriptor>,
        cwd: &str,
        path: &str,
        request: OpenRequest,
        creds: &syscall::Credentials,
    ) -> Result<FsDescriptor, syscall::FsOpError> {
        let base_dir = base.map_or(cwd, |f| f.path.as_str());
        self.refresh_proc_if_needed(base_dir, path).await;
        let now = self.shared.clock.lock().system_time_nanos();
        let payer = self.shared.launched_instance.storage_payer();
        let fs = self.shared.current_filesystem();
        let opened = fs
            .open_at(base_dir, path, request, creds, now, &payer)
            .await;
        let (info, container_path, mount_hold) = match opened {
            Ok(ok) => ok,
            Err(syscall::FsOpError::Fs(FsError::NoEntry)) => {
                let servers = self
                    .shared
                    .runtime_state
                    .network_service()
                    .map(|service| service.dns_servers())
                    .unwrap_or_default();
                return synthetic_etc_open(
                    &self.shared.container,
                    base_dir,
                    path,
                    &servers,
                    request,
                )
                .map_err(Into::into);
            }
            Err(error) => return Err(error),
        };
        let mut flags = FsDescriptorFlags::empty();
        if request.read {
            flags |= FsDescriptorFlags::READ;
        }
        if request.write {
            flags |= FsDescriptorFlags::WRITE;
        }
        if request.sync {
            flags |= FsDescriptorFlags::FILE_INTEGRITY_SYNC;
        }
        if request.dsync {
            flags |= FsDescriptorFlags::DATA_INTEGRITY_SYNC;
        }
        if info.metadata.kind == NodeKind::Directory {
            flags |= FsDescriptorFlags::MUTATE_DIRECTORY;
        }
        let close_watch = if request.path_only {
            None
        } else if let Ok(resolved) = self.shared.current_filesystem().resolve(&container_path) {
            let is_dir = info.metadata.kind == NodeKind::Directory;
            let hub = resolved.fs().watch_hub().clone();
            let parent = if let Some((parent_path, name)) = resolved.fs_path().split_last() {
                resolved
                    .fs()
                    .stat(parent_path)
                    .await
                    .ok()
                    .map(|md| (md.id, String::from(name)))
            } else {
                None
            };
            hub.notify_open(
                parent.as_ref().map(|(id, n)| (*id, n.as_str())),
                info.metadata.id,
                is_dir,
            );
            Some(crate::CloseWatchGuard::new(
                hub,
                parent,
                info.metadata.id,
                is_dir,
                request.write,
            ))
        } else {
            None
        };
        Ok(FsDescriptor {
            path: container_path,
            kind: node_kind_to_component(info.metadata.kind),
            flags,
            identity: Some(crate::vfs::object_identity(&info.metadata)),
            mount: mount_hold,
            open: None,
            drm: crate::vfs::DrmAttachment::NONE,
            close_watch,
        })
    }

    async fn stat_path(
        &self,
        base: Option<&FsDescriptor>,
        cwd: &str,
        path: &str,
        follow: bool,
        creds: &syscall::Credentials,
    ) -> Result<(FileStat, String), syscall::FsOpError> {
        let base_dir = base.map_or(cwd, |f| f.path.as_str());
        self.refresh_proc_if_needed(base_dir, path).await;
        let caller = self.caller_for(base_dir, path);
        match self
            .shared
            .current_filesystem()
            .stat_at_for(base_dir, path, follow, creds, Some(caller))
            .await
        {
            Ok((info, resolved_path)) => Ok((container_info_to_stat(&info), resolved_path)),
            Err(syscall::FsOpError::Fs(FsError::NoEntry)) => {
                let servers = self
                    .shared
                    .runtime_state
                    .network_service()
                    .map(|service| service.dns_servers())
                    .unwrap_or_default();
                synthetic_etc_stat_lookup(&self.shared.container, base_dir, path, &servers)
                    .map_err(Into::into)
            }
            Err(error) => Err(error),
        }
    }

    async fn stat_file(&self, file: &FsDescriptor) -> Result<FileStat, syscall::FsOpError> {
        if let Some(drm) = file.drm.as_ref() {
            return Ok(drm.stat());
        }
        if let Some(id) = file.identity
            && self.shared.container.memfds().owns_identity(id)
        {
            return self.shared.container.memfds().stat(id);
        }
        match self.shared.current_filesystem().stat_descriptor(file).await {
            Ok(info) => Ok(container_info_to_stat(&info)),
            Err(syscall::FsOpError::Fs(FsError::NoEntry)) => {
                let servers = self
                    .shared
                    .runtime_state
                    .network_service()
                    .map(|service| service.dns_servers())
                    .unwrap_or_default();
                if let Some(bytes) = self
                    .shared
                    .container
                    .synthetic_etc_file(&file.path, &servers)
                {
                    return Ok(synthetic_etc_stat(&file.path, bytes.len() as u64));
                }
                Err(FsError::NoEntry.into())
            }
            Err(error) => Err(error),
        }
    }

    async fn access_path(
        &self,
        base: Option<&FsDescriptor>,
        cwd: &str,
        path: &str,
        check: AccessCheck,
        creds: &syscall::Credentials,
    ) -> Result<(), syscall::FsOpError> {
        let base_dir = base.map_or(cwd, |f| f.path.as_str());
        self.refresh_proc_if_needed(base_dir, path).await;
        let caller = self.caller_for(base_dir, path);
        match self
            .shared
            .current_filesystem()
            .access_at_for(base_dir, path, check, creds, Some(caller))
            .await
        {
            Ok(()) => Ok(()),
            Err(syscall::FsOpError::Fs(FsError::NoEntry)) => {
                let servers = self
                    .shared
                    .runtime_state
                    .network_service()
                    .map(|service| service.dns_servers())
                    .unwrap_or_default();
                synthetic_etc_access_lookup(&self.shared.container, base_dir, path, &servers, check)
                    .map_err(Into::into)
            }
            Err(error) => Err(error),
        }
    }

    async fn can_chdir_file(
        &self,
        file: &FsDescriptor,
        creds: &syscall::Credentials,
    ) -> Result<(), syscall::FsOpError> {
        self.shared
            .current_filesystem()
            .can_chdir(&file.path, creds)
            .await
    }

    async fn read_at(
        &self,
        file: &FsDescriptor,
        offset: u64,
        max_bytes: usize,
    ) -> Result<Bytes, syscall::FsOpError> {
        if file.drm.as_ref().is_some() {
            return Err(FsError::Invalid.into());
        }
        if let Some(id) = file.identity
            && self.shared.container.memfds().owns_identity(id)
        {
            return self
                .shared
                .container
                .memfds()
                .read_at(id, offset, max_bytes);
        }
        self.refresh_proc_if_needed(&file.path, "").await;
        match self
            .shared
            .current_filesystem()
            .read_descriptor_at(file, offset, max_bytes)
            .await
        {
            Ok(bytes) => {
                if !bytes.is_empty()
                    && let Some(guard) = file.close_watch.as_ref()
                {
                    guard.notify_access();
                }
                if !bytes.is_empty()
                    && let Some(id) = file.identity
                    && self
                        .shared
                        .container
                        .shared_files()
                        .get(id.domain().raw(), id.local())
                        .is_some()
                {
                    let mut buf = bytes.to_vec();
                    self.shared.container.shared_files().overlay_file_read(
                        id.domain().raw(),
                        id.local(),
                        offset,
                        &mut buf,
                    );
                    return Ok(Bytes::from(buf));
                }
                Ok(bytes)
            }
            Err(syscall::FsOpError::Fs(FsError::NoEntry)) => {
                let servers = self
                    .shared
                    .runtime_state
                    .network_service()
                    .map(|service| service.dns_servers())
                    .unwrap_or_default();
                if let Some(bytes) = self
                    .shared
                    .container
                    .synthetic_etc_file(&file.path, &servers)
                {
                    let start = usize::try_from(offset)
                        .unwrap_or(bytes.len())
                        .min(bytes.len());
                    let end = start.saturating_add(max_bytes).min(bytes.len());
                    return Ok(Bytes::copy_from_slice(&bytes[start..end]));
                }
                Err(FsError::NoEntry.into())
            }
            Err(error) => Err(error),
        }
    }

    async fn write_at(
        &mut self,
        file: &FsDescriptor,
        position: WritePosition,
        bytes: &[u8],
        creds: &syscall::Credentials,
    ) -> Result<Landed, syscall::FsOpError> {
        if file.drm.as_ref().is_some() {
            return Err(FsError::Invalid.into());
        }
        let now = self.shared.clock.lock().system_time_nanos();
        if let Some(id) = file.identity
            && self.shared.container.memfds().owns_identity(id)
        {
            let result = self
                .shared
                .container
                .memfds()
                .write_at(id, position, bytes, now);
            if matches!(result, Err(syscall::FsOpError::Fs(FsError::OutOfMemory))) {
                crate::wasmtime_adapter::store::request_oom_kill(
                    &self.shared.runtime_state,
                    &self.shared.runtime_state.instance_registry(),
                    &self.shared.cpu,
                    self.shared.launched_instance.id(),
                    crate::MemoryPool::User,
                    bytes.len().max(helios_hal::pmm::PhysFrame::SIZE),
                );
            }
            return result;
        }
        let payer = self.shared.launched_instance.storage_payer();
        let caller_user_ns = self.shared.current_user_ns();
        let result = self
            .shared
            .current_filesystem()
            .write_at_with_userns(
                &file.path,
                position,
                bytes,
                creds,
                Some(&caller_user_ns),
                now,
                &payer,
            )
            .await;
        if let Ok(landed) = &result
            && landed.len > 0
            && let Some(id) = file.identity
        {
            self.shared.container.shared_files().apply_file_write(
                id.domain().raw(),
                id.local(),
                landed.offset,
                &bytes[..landed.len],
            );
        }
        if matches!(result, Err(syscall::FsOpError::Fs(FsError::OutOfMemory))) {
            crate::wasmtime_adapter::store::request_oom_kill(
                &self.shared.runtime_state,
                &self.shared.runtime_state.instance_registry(),
                &self.shared.cpu,
                self.shared.launched_instance.id(),
                crate::MemoryPool::User,
                bytes.len().max(helios_hal::pmm::PhysFrame::SIZE),
            );
        }
        result
    }

    async fn list_dir(
        &self,
        file: &FsDescriptor,
    ) -> Result<(u64, u64, Vec<DirListEntry>), syscall::FsOpError> {
        self.refresh_proc_if_needed(&file.path, "").await;
        let (self_ino, parent_ino, entries) = self
            .shared
            .current_filesystem()
            .list_with_inodes(&file.path)
            .await?;
        if let Some(guard) = file.close_watch.as_ref() {
            guard.notify_access();
        }
        let out = entries
            .into_iter()
            .map(|entry| DirListEntry {
                name: entry.name,
                kind: entry.kind,
                inode: entry.inode,
            })
            .collect();
        Ok((self_ino, parent_ino, out))
    }

    async fn set_size_file(
        &mut self,
        file: &FsDescriptor,
        size: u64,
        creds: &syscall::Credentials,
    ) -> Result<(), syscall::FsOpError> {
        let now = self.shared.clock.lock().system_time_nanos();
        if let Some(id) = file.identity
            && self.shared.container.memfds().owns_identity(id)
        {
            self.shared.container.memfds().set_size(id, size, now)?;
            let key = (id.domain().raw(), id.local());
            let eof_page = size.div_ceil(PhysFrame::SIZE as u64) * PhysFrame::SIZE as u64;
            let discard_ranges = self
                .shared
                .shared_mem
                .lock()
                .pages_beyond_eof(key, eof_page);
            for (start, end) in discard_ranges {
                let _ = self.shared.space.discard(page_range(start, end - start));
            }
            return Ok(());
        }
        let payer = self.shared.launched_instance.storage_payer();
        self.shared
            .current_filesystem()
            .set_size(&file.path, size, creds, now, &payer)
            .await?;
        if let Some(id) = file.identity {
            let key = (id.domain().raw(), id.local());
            self.shared
                .container
                .shared_files()
                .truncate(key.0, key.1, size);
            let eof_page = size.div_ceil(PhysFrame::SIZE as u64) * PhysFrame::SIZE as u64;
            let discard_ranges = self
                .shared
                .shared_mem
                .lock()
                .pages_beyond_eof(key, eof_page);
            for (start, end) in discard_ranges {
                let _ = self.shared.space.discard(page_range(start, end - start));
            }
        }
        Ok(())
    }

    async fn set_size_path(
        &mut self,
        cwd: &str,
        path: &str,
        size: u64,
        creds: &syscall::Credentials,
    ) -> Result<(), syscall::FsOpError> {
        let now = self.shared.clock.lock().system_time_nanos();
        let payer = self.shared.launched_instance.storage_payer();
        let fs = self.shared.current_filesystem();
        let file_key = fs
            .stat_at(cwd, path, true, creds)
            .await
            .ok()
            .map(|(info, _)| (info.metadata.id.device.raw(), info.metadata.id.inode));
        fs.set_size_at(cwd, path, size, creds, now, &payer).await?;
        if let Some(key) = file_key {
            self.shared
                .container
                .shared_files()
                .truncate(key.0, key.1, size);
            let eof_page = size.div_ceil(PhysFrame::SIZE as u64) * PhysFrame::SIZE as u64;
            let discard_ranges = self
                .shared
                .shared_mem
                .lock()
                .pages_beyond_eof(key, eof_page);
            for (start, end) in discard_ranges {
                let _ = self.shared.space.discard(page_range(start, end - start));
            }
        }
        Ok(())
    }

    async fn sync(&self, file: &FsDescriptor, data_only: bool) -> Result<(), syscall::FsOpError> {
        if let Some(id) = file.identity
            && self.shared.container.memfds().owns_identity(id)
        {
            return Ok(());
        }
        self.shared
            .current_filesystem()
            .sync(&file.path, data_only)
            .await
    }

    async fn read_link(
        &self,
        base: Option<&FsDescriptor>,
        cwd: &str,
        path: &str,
        creds: &syscall::Credentials,
    ) -> Result<String, syscall::FsOpError> {
        if self.shared.grants.symlink_read.is_none() {
            return Err(FsError::NotPermitted.into());
        }
        if path.is_empty() {
            let Some(file) = base else {
                return Err(FsError::NoEntry.into());
            };
            self.refresh_proc_if_needed(&file.path, "").await;
            let caller = self.caller_for(&file.path, "");
            return self
                .shared
                .current_filesystem()
                .read_link_resolved_for(&file.path, Some(caller))
                .await;
        }
        let base_dir = base.map_or(cwd, |f| f.path.as_str());
        self.refresh_proc_if_needed(base_dir, path).await;
        let caller = self.caller_for(base_dir, path);
        self.shared
            .current_filesystem()
            .read_link_at_for(base_dir, path, creds, Some(caller))
            .await
    }

    async fn mkdir(
        &mut self,
        base: Option<&FsDescriptor>,
        cwd: &str,
        path: &str,
        mode: u32,
        umask: u32,
        creds: &syscall::Credentials,
    ) -> Result<(), syscall::FsOpError> {
        let base_dir = base.map_or(cwd, |f| f.path.as_str());
        let now = self.shared.clock.lock().system_time_nanos();
        let payer = self.shared.launched_instance.storage_payer();
        self.shared
            .current_filesystem()
            .mkdir_at(base_dir, path, mode, umask, creds, now, &payer)
            .await
    }

    async fn mknod(
        &mut self,
        base: Option<&FsDescriptor>,
        cwd: &str,
        path: &str,
        kind: NodeKind,
        mode: u32,
        umask: u32,
        rdev: u64,
        creds: &syscall::Credentials,
    ) -> Result<(), syscall::FsOpError> {
        let base_dir = base.map_or(cwd, |f| f.path.as_str());
        let now = self.shared.clock.lock().system_time_nanos();
        let payer = self.shared.launched_instance.storage_payer();
        self.shared
            .current_filesystem()
            .mknod_at(base_dir, path, kind, mode, umask, rdev, creds, now, &payer)
            .await
    }

    async fn unlink(
        &mut self,
        base: Option<&FsDescriptor>,
        cwd: &str,
        path: &str,
        remove_dir: bool,
        creds: &syscall::Credentials,
    ) -> Result<(), syscall::FsOpError> {
        let base_dir = base.map_or(cwd, |f| f.path.as_str());
        let now = self.shared.clock.lock().system_time_nanos();
        let payer = self.shared.launched_instance.storage_payer();
        self.shared
            .current_filesystem()
            .unlink_at(base_dir, path, remove_dir, creds, now, &payer)
            .await
    }

    async fn rename(
        &mut self,
        old_base: Option<&FsDescriptor>,
        old_path: &str,
        new_base: Option<&FsDescriptor>,
        new_path: &str,
        cwd: &str,
        mode: RenameMode,
        creds: &syscall::Credentials,
    ) -> Result<(), syscall::FsOpError> {
        let old_dir = old_base.map_or(cwd, |f| f.path.as_str());
        let new_dir = new_base.map_or(cwd, |f| f.path.as_str());
        let now = self.shared.clock.lock().system_time_nanos();
        let payer = self.shared.launched_instance.storage_payer();
        self.shared
            .current_filesystem()
            .rename_at(
                old_dir, old_path, new_dir, new_path, mode, creds, now, &payer,
            )
            .await
    }

    async fn link(
        &mut self,
        old_base: Option<&FsDescriptor>,
        old_path: &str,
        new_base: Option<&FsDescriptor>,
        new_path: &str,
        cwd: &str,
        options: LinkOptions,
        creds: &syscall::Credentials,
    ) -> Result<(), syscall::FsOpError> {
        if self.shared.grants.link_source.is_none() {
            return Err(FsError::NotPermitted.into());
        }
        let old_dir = old_base.map_or(cwd, |f| f.path.as_str());
        let new_dir = new_base.map_or(cwd, |f| f.path.as_str());
        let now = self.shared.clock.lock().system_time_nanos();
        let payer = self.shared.launched_instance.storage_payer();
        self.shared
            .current_filesystem()
            .link_at(
                old_dir,
                old_path,
                new_dir,
                new_path,
                options.follow,
                options.empty_path,
                creds,
                now,
                &payer,
            )
            .await
    }

    async fn symlink(
        &mut self,
        target: &str,
        base: Option<&FsDescriptor>,
        cwd: &str,
        link_path: &str,
        creds: &syscall::Credentials,
    ) -> Result<(), syscall::FsOpError> {
        if self.shared.grants.symlink_create.is_none() {
            return Err(FsError::NotPermitted.into());
        }
        let base_dir = base.map_or(cwd, |f| f.path.as_str());
        let now = self.shared.clock.lock().system_time_nanos();
        let payer = self.shared.launched_instance.storage_payer();
        self.shared
            .current_filesystem()
            .symlink_at(target, base_dir, link_path, creds, now, &payer)
            .await
    }

    async fn set_times_path(
        &mut self,
        base: Option<&FsDescriptor>,
        cwd: &str,
        path: &str,
        follow: bool,
        access: TimeUpdate,
        modified: TimeUpdate,
        creds: &syscall::Credentials,
    ) -> Result<(), syscall::FsOpError> {
        let base_dir = base.map_or(cwd, |f| f.path.as_str());
        let now = self.shared.clock.lock().system_time_nanos();
        let payer = self.shared.launched_instance.storage_payer();
        self.shared
            .current_filesystem()
            .set_times_at(base_dir, path, follow, access, modified, creds, now, &payer)
            .await
    }

    async fn set_times_file(
        &mut self,
        file: &FsDescriptor,
        access: TimeUpdate,
        modified: TimeUpdate,
        creds: &syscall::Credentials,
    ) -> Result<(), syscall::FsOpError> {
        let now = self.shared.clock.lock().system_time_nanos();
        if let Some(id) = file.identity
            && self.shared.container.memfds().owns_identity(id)
        {
            return self
                .shared
                .container
                .memfds()
                .set_times(id, access, modified, creds, now);
        }
        let payer = self.shared.launched_instance.storage_payer();
        self.shared
            .current_filesystem()
            .set_times_resolved(&file.path, access, modified, creds, now, &payer)
            .await
    }

    async fn chmod_path(
        &mut self,
        base: Option<&FsDescriptor>,
        cwd: &str,
        path: &str,
        follow: bool,
        mode: u32,
        creds: &syscall::Credentials,
    ) -> Result<(), syscall::FsOpError> {
        let base_dir = base.map_or(cwd, |f| f.path.as_str());
        let now = self.shared.clock.lock().system_time_nanos();
        let payer = self.shared.launched_instance.storage_payer();
        self.shared
            .current_filesystem()
            .chmod_at(base_dir, path, follow, mode, creds, now, &payer)
            .await
    }

    async fn chmod_file(
        &mut self,
        file: &FsDescriptor,
        mode: u32,
        creds: &syscall::Credentials,
    ) -> Result<(), syscall::FsOpError> {
        let now = self.shared.clock.lock().system_time_nanos();
        if let Some(id) = file.identity
            && self.shared.container.memfds().owns_identity(id)
        {
            return self.shared.container.memfds().chmod(id, mode, creds, now);
        }
        let payer = self.shared.launched_instance.storage_payer();
        self.shared
            .current_filesystem()
            .chmod_resolved(&file.path, mode, creds, now, &payer)
            .await
    }

    async fn chown_path(
        &mut self,
        base: Option<&FsDescriptor>,
        cwd: &str,
        path: &str,
        follow: bool,
        uid: Option<u32>,
        gid: Option<u32>,
        creds: &syscall::Credentials,
    ) -> Result<(), syscall::FsOpError> {
        let base_dir = base.map_or(cwd, |f| f.path.as_str());
        let now = self.shared.clock.lock().system_time_nanos();
        let payer = self.shared.launched_instance.storage_payer();
        self.shared
            .current_filesystem()
            .chown_at(base_dir, path, follow, uid, gid, creds, now, &payer)
            .await
    }

    async fn chown_file(
        &mut self,
        file: &FsDescriptor,
        uid: Option<u32>,
        gid: Option<u32>,
        creds: &syscall::Credentials,
    ) -> Result<(), syscall::FsOpError> {
        let now = self.shared.clock.lock().system_time_nanos();
        if let Some(id) = file.identity
            && self.shared.container.memfds().owns_identity(id)
        {
            return self
                .shared
                .container
                .memfds()
                .chown(id, uid, gid, creds, now);
        }
        let payer = self.shared.launched_instance.storage_payer();
        self.shared
            .current_filesystem()
            .chown_resolved(&file.path, uid, gid, creds, now, &payer)
            .await
    }

    async fn get_xattr_path(
        &self,
        cwd: &str,
        path: &str,
        follow: bool,
        name: &str,
        creds: &syscall::Credentials,
    ) -> Result<Vec<u8>, syscall::FsOpError> {
        self.shared
            .current_filesystem()
            .get_xattr_at(cwd, path, follow, name, creds)
            .await
    }

    async fn get_xattr_file(
        &self,
        file: &FsDescriptor,
        name: &str,
        creds: &syscall::Credentials,
    ) -> Result<Vec<u8>, syscall::FsOpError> {
        self.shared
            .current_filesystem()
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
        mode: syscall::XattrSetMode,
        creds: &syscall::Credentials,
    ) -> Result<(), syscall::FsOpError> {
        let now = self.shared.clock.lock().system_time_nanos();
        let payer = self.shared.launched_instance.storage_payer();
        self.shared
            .current_filesystem()
            .set_xattr_at(cwd, path, follow, name, value, mode, creds, now, &payer)
            .await
    }

    async fn set_xattr_file(
        &mut self,
        file: &FsDescriptor,
        name: &str,
        value: &[u8],
        mode: syscall::XattrSetMode,
        creds: &syscall::Credentials,
    ) -> Result<(), syscall::FsOpError> {
        let now = self.shared.clock.lock().system_time_nanos();
        let payer = self.shared.launched_instance.storage_payer();
        self.shared
            .current_filesystem()
            .set_xattr_resolved(&file.path, name, value, mode, creds, now, &payer)
            .await
    }

    async fn list_xattrs_path(
        &self,
        cwd: &str,
        path: &str,
        follow: bool,
        creds: &syscall::Credentials,
    ) -> Result<Vec<String>, syscall::FsOpError> {
        self.shared
            .current_filesystem()
            .list_xattrs_at(cwd, path, follow, creds)
            .await
    }

    async fn list_xattrs_file(
        &self,
        file: &FsDescriptor,
        creds: &syscall::Credentials,
    ) -> Result<Vec<String>, syscall::FsOpError> {
        self.shared
            .current_filesystem()
            .list_xattrs_resolved(&file.path, creds)
            .await
    }

    async fn remove_xattr_path(
        &mut self,
        cwd: &str,
        path: &str,
        follow: bool,
        name: &str,
        creds: &syscall::Credentials,
    ) -> Result<(), syscall::FsOpError> {
        let now = self.shared.clock.lock().system_time_nanos();
        let payer = self.shared.launched_instance.storage_payer();
        self.shared
            .current_filesystem()
            .remove_xattr_at(cwd, path, follow, name, creds, now, &payer)
            .await
    }

    async fn remove_xattr_file(
        &mut self,
        file: &FsDescriptor,
        name: &str,
        creds: &syscall::Credentials,
    ) -> Result<(), syscall::FsOpError> {
        let now = self.shared.clock.lock().system_time_nanos();
        let payer = self.shared.launched_instance.storage_payer();
        self.shared
            .current_filesystem()
            .remove_xattr_resolved(&file.path, name, creds, now, &payer)
            .await
    }

    fn create_memfd(
        &mut self,
        name: &str,
        flags: u32,
        creds: &syscall::Credentials,
    ) -> Result<(FsDescriptor, helios_unix::MemfdHandle), syscall::FsOpError> {
        let now = self.shared.clock.lock().system_time_nanos();
        let (id, path, handle) = self
            .shared
            .container
            .memfds()
            .create(name, flags, creds, now);
        let desc = FsDescriptor {
            path,
            kind: ComponentFsNodeKind::File,
            flags: FsDescriptorFlags::READ | FsDescriptorFlags::WRITE,
            identity: Some(id),
            mount: None,
            open: None,
            drm: crate::vfs::DrmAttachment::NONE,
            close_watch: None,
        };
        Ok((desc, handle))
    }

    fn reopen_memfd(
        &mut self,
        file: &FsDescriptor,
        request: OpenRequest,
        creds: &syscall::Credentials,
    ) -> Result<Option<(FsDescriptor, helios_unix::MemfdHandle)>, syscall::FsOpError> {
        let Some(id) = file.identity else {
            return Ok(None);
        };
        if !self.shared.container.memfds().owns_identity(id) {
            return Ok(None);
        }
        let now = self.shared.clock.lock().system_time_nanos();
        let (reopened_id, path, handle) = self
            .shared
            .container
            .memfds()
            .reopen(id, request, creds, now)?;
        let mut flags = FsDescriptorFlags::empty();
        if request.read {
            flags |= FsDescriptorFlags::READ;
        }
        if request.write {
            flags |= FsDescriptorFlags::WRITE;
        }
        let desc = FsDescriptor {
            path,
            kind: ComponentFsNodeKind::File,
            flags,
            identity: Some(reopened_id),
            mount: None,
            open: None,
            drm: crate::vfs::DrmAttachment::NONE,
            close_watch: None,
        };
        Ok(Some((desc, handle)))
    }

    fn memfd_handle(&self, file: &FsDescriptor) -> Option<helios_unix::MemfdHandle> {
        let id = file.identity?;
        self.shared.container.memfds().handle(id)
    }

    fn memfd_get_seals(&self, file: &FsDescriptor) -> Option<u32> {
        let id = file.identity?;
        self.shared.container.memfds().get_seals(id)
    }

    fn memfd_add_seals(
        &mut self,
        file: &FsDescriptor,
        seals: u32,
    ) -> Result<(), syscall::FsOpError> {
        let Some(id) = file.identity else {
            return Err(syscall::FsOpError::Fs(FsError::Invalid));
        };
        self.shared.container.memfds().add_seals(id, seals)
    }

    fn memfd_acquire_writable_map(
        &self,
        file: &FsDescriptor,
    ) -> Result<Option<helios_unix::MemfdWritableMapHold>, syscall::FsOpError> {
        let Some(id) = file.identity else {
            return Ok(None);
        };
        self.shared.container.memfds().acquire_writable_map(id)
    }

    fn reap_memfds(&self) {
        self.shared.container.memfds().reap_unreferenced();
    }

    fn sync_process_memfds(&self, pid: u32, fds: &[(i32, FsDescriptor)]) {
        let memfds = self.shared.container.memfds();
        let mapped: Vec<(i32, u64)> = fds
            .iter()
            .filter_map(|(fd, desc)| {
                let id = desc.identity?;
                memfds.owns_identity(id).then_some((*fd, id.local()))
            })
            .collect();
        memfds.set_process_fds(pid, mapped);
        if pid == self.shared.pid.get() {
            let snapshot = snapshot_process_fds(&self.shared.descriptors_handle.lock());
            for (reg, pid_in_ns, _) in &self.shared.proc_entries {
                reg.update_process(*pid_in_ns, |rec| rec.fds = snapshot.clone());
            }
        } else {
            self.shared
                .current_proc_registry()
                .update_process(pid, |rec| {
                    rec.fds.retain(|entry| !entry.target.starts_with("/memfd:"));
                    for (fd, desc) in fds {
                        rec.fds.push(crate::ProcFdEntry {
                            fd: *fd,
                            target: desc.path.clone(),
                            pos: 0,
                            flags: 0,
                            mnt_id: 1,
                        });
                    }
                });
        }
    }

    fn sync_process_fds(&self, pid: u32) {
        if pid == self.shared.pid.get() {
            let snapshot = snapshot_process_fds(&self.shared.descriptors_handle.lock());
            for (reg, pid_in_ns, _) in &self.shared.proc_entries {
                reg.update_process(*pid_in_ns, |rec| rec.fds = snapshot.clone());
            }
        }
    }

    fn inotify_init(&mut self) -> Result<crate::FsWatcher, syscall::FsOpError> {
        self.shared
            .container
            .fs_watch()
            .create_watcher()
            .map_err(watch_error_to_fs_op)
    }

    async fn inotify_add_watch(
        &mut self,
        watcher: &crate::FsWatcher,
        cwd: &str,
        path: &str,
        mask: u32,
        creds: &syscall::Credentials,
    ) -> Result<i32, syscall::FsOpError> {
        let options = crate::WatchOptions {
            only_dir: mask & syscall::IN_ONLYDIR != 0,
            dont_follow: mask & syscall::IN_DONT_FOLLOW != 0,
            excl_unlink: mask & syscall::IN_EXCL_UNLINK != 0,
            mask_add: mask & syscall::IN_MASK_ADD != 0,
            mask_create: mask & syscall::IN_MASK_CREATE != 0,
            oneshot: mask & syscall::IN_ONESHOT != 0,
        };
        let event_mask =
            crate::FsEventMask::from_bits_truncate(mask) & crate::FsEventMask::ALL_EVENTS;
        let caller = self.caller_for(cwd, path);
        let (hub, node_id, is_dir) = self
            .shared
            .current_filesystem()
            .resolve_for_watch(cwd, path, !options.dont_follow, creds, Some(caller))
            .await?;
        let handle = watcher
            .add_watch_linux(&hub, node_id, is_dir, event_mask, options)
            .map_err(watch_error_to_fs_op)?;
        Ok(handle.watch_descriptor())
    }

    fn inotify_rm_watch(
        &mut self,
        watcher: &crate::FsWatcher,
        wd: i32,
    ) -> Result<(), syscall::FsOpError> {
        let Some(id) = crate::WatchId::new(wd) else {
            return Err(FsError::Invalid.into());
        };
        watcher.remove_watch(id).map_err(watch_error_to_fs_op)
    }

    fn sync_process_cwd(&self, pid: u32, cwd: &str) {
        if pid == self.shared.pid.get() {
            for (reg, pid_in_ns, _) in &self.shared.proc_entries {
                reg.update_process(*pid_in_ns, |rec| rec.cwd = String::from(cwd));
            }
        } else {
            let cwd = String::from(cwd);
            self.shared
                .current_proc_registry()
                .update_process(pid, |rec| rec.cwd = cwd);
        }
    }

    fn shm_get(
        &mut self,
        key: i32,
        size: u64,
        flags: u32,
        pid: u32,
        creds: &syscall::Credentials,
        now_secs: i64,
    ) -> Result<i32, u64> {
        self.shared
            .current_ipc()
            .sysv_shm()
            .shmget(key, size, flags, pid, creds, now_secs)
    }

    fn shm_prepare_attach(
        &mut self,
        shmid: i32,
        read_only: bool,
        exec: bool,
        creds: &syscall::Credentials,
    ) -> Result<u64, u64> {
        self.shared
            .current_ipc()
            .sysv_shm()
            .prepare_attach(shmid, read_only, exec, creds)
    }

    fn shm_commit_attach(&mut self, shmid: i32, pid: u32, now_secs: i64) {
        self.shared
            .current_ipc()
            .sysv_shm()
            .commit_attach(shmid, pid, now_secs);
    }

    fn shm_detach(&mut self, shmid: i32, pid: u32, now_secs: i64) {
        self.shared
            .current_ipc()
            .sysv_shm()
            .detach(shmid, pid, now_secs);
    }

    fn shm_fork_attach(&mut self, shmid: i32) {
        self.shared.current_ipc().sysv_shm().fork_attach(shmid);
    }

    fn shm_fork_rollback(&mut self, shmid: i32) {
        self.shared.current_ipc().sysv_shm().fork_rollback(shmid);
    }

    fn shm_ctl_stat(
        &self,
        shmid: i32,
        by_index: bool,
        check_perms: bool,
        creds: &syscall::Credentials,
    ) -> Result<(i32, syscall::ShmStat), u64> {
        self.shared
            .current_ipc()
            .sysv_shm()
            .ctl_stat(shmid, by_index, check_perms, creds)
    }

    fn shm_ctl_set(
        &mut self,
        shmid: i32,
        uid: u32,
        gid: u32,
        mode: u32,
        creds: &syscall::Credentials,
        now_secs: i64,
    ) -> Result<(), u64> {
        self.shared
            .current_ipc()
            .sysv_shm()
            .ctl_set(shmid, uid, gid, mode, creds, now_secs)
    }

    fn shm_ctl_rmid(
        &mut self,
        shmid: i32,
        creds: &syscall::Credentials,
        now_secs: i64,
    ) -> Result<(), u64> {
        self.shared
            .current_ipc()
            .sysv_shm()
            .ctl_rmid(shmid, creds, now_secs)
    }

    fn shm_ctl_lock(
        &mut self,
        shmid: i32,
        lock: bool,
        creds: &syscall::Credentials,
    ) -> Result<(), u64> {
        self.shared
            .current_ipc()
            .sysv_shm()
            .ctl_lock(shmid, lock, creds)
    }

    fn shm_ctl_info(&self) -> (i32, syscall::ShmUsageInfo) {
        self.shared.current_ipc().sysv_shm().ctl_info()
    }

    async fn mount(
        &mut self,
        source: Option<&str>,
        target: &str,
        fstype: Option<&str>,
        flags: u64,
        data: Option<&str>,
        cwd: &str,
        creds: &syscall::Credentials,
        user_ns: &syscall::UserNamespace,
    ) -> Result<(), syscall::FsOpError> {
        let mnt = self.shared.current_mnt_ns();
        let proc_reg = self.shared.current_proc_registry();
        mnt.mount(
            source, target, fstype, flags, data, cwd, creds, user_ns, &proc_reg,
        )
        .await?;
        proc_reg.set_mounts(mnt.filesystem().proc_mount_entries());
        Ok(())
    }

    async fn umount2(
        &mut self,
        target: &str,
        flags: u64,
        cwd: &str,
        creds: &syscall::Credentials,
        user_ns: &syscall::UserNamespace,
    ) -> Result<(), syscall::FsOpError> {
        let mnt = self.shared.current_mnt_ns();
        mnt.umount2(target, flags, cwd, creds, user_ns).await?;
        let proc_reg = self.shared.current_proc_registry();
        proc_reg.set_mounts(mnt.filesystem().proc_mount_entries());
        Ok(())
    }

    async fn pivot_root(
        &mut self,
        new_root: &str,
        put_old: &str,
        cwd: &str,
        creds: &syscall::Credentials,
        user_ns: &syscall::UserNamespace,
    ) -> Result<(), syscall::FsOpError> {
        let mnt = self.shared.current_mnt_ns();
        mnt.pivot_root(new_root, put_old, cwd, creds, user_ns)
            .await?;
        let proc_reg = self.shared.current_proc_registry();
        proc_reg.set_mounts(mnt.filesystem().proc_mount_entries());
        Ok(())
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, Space: UserSpace> syscall::Clock
    for LinuxThreadPlatform<CpuImpl, Net, StorageImpl, VsockImpl, Space>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    /// The uptime clock, the one WASIX's `clock_time_get` reads.
    fn now_nanos(&self) -> u64 {
        self.shared
            .runtime_state
            .uptime_nanos(self.shared.cpu.now().ticks())
    }

    async fn sleep_until(&self, deadline: u64) {
        let remaining = deadline.saturating_sub(self.now_nanos());
        self.shared
            .timer
            .sleep_for(Duration::from_nanos(remaining))
            .await;
    }
}

fn materialize_exported_fence<CpuImpl: Cpu + Clone>(
    exported: crate::drm::ExportedFence,
    spawner: &crate::InstanceSpawner<CpuImpl>,
) -> Result<crate::SharedTimeline, DrmError> {
    match exported {
        crate::drm::ExportedFence::Direct(timeline) => Ok(timeline),
        crate::drm::ExportedFence::Bridge {
            timeline,
            source,
            points,
        } => {
            spawner
                .try_spawn_detached(crate::drm::bridge_fence_points(points, source))
                .map_err(|_| DrmError::OutOfMemory)?;
            Ok(timeline)
        }
    }
}

fn drm_fs_descriptor(path: &str, drm: crate::drm::DrmFd, flags: FsDescriptorFlags) -> FsDescriptor {
    FsDescriptor {
        path: String::from(path),
        kind: ComponentFsNodeKind::File,
        flags,
        identity: None,
        mount: None,
        open: None,
        drm: crate::vfs::DrmAttachment::some(drm),
        close_watch: None,
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, Space: UserSpace> Drm<LinuxResources<Net, VsockImpl>>
    for LinuxThreadPlatform<CpuImpl, Net, StorageImpl, VsockImpl, Space>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn drm_fd_kind(&self, file: &FsDescriptor) -> Option<DrmFdKind> {
        file.drm.as_ref().map(crate::drm::DrmFd::kind)
    }

    fn drm_poll_state(&self, file: &FsDescriptor) -> Option<DrmPollState> {
        file.drm.as_ref().map(crate::drm::DrmFd::poll_state)
    }

    async fn drm_prepare_mmap(
        &self,
        file: &FsDescriptor,
        offset: u64,
        length: u64,
        access: PageFlags,
        is_shared: bool,
    ) -> Option<Result<DrmDeviceMap, DrmError>> {
        let drm = file.drm.as_ref()?.clone();
        Some(match drm {
            crate::drm::DrmFd::RenderNode(node) => {
                node.prepare_mmap(offset, length, access, is_shared).await
            }
            crate::drm::DrmFd::DmaBuf(buf) => {
                buf.prepare_mmap(offset, length, access, is_shared).await
            }
            crate::drm::DrmFd::SyncFile(_) | crate::drm::DrmFd::SyncObj(_) => {
                Err(DrmError::Invalid)
            }
        })
    }

    fn drm_version(&self, file: &FsDescriptor) -> Result<DrmVersionInfo, DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?;
        Ok(node.version())
    }

    fn drm_get_cap(&self, file: &FsDescriptor, capability: u64) -> Result<u64, DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?;
        node.get_cap(capability)
    }

    async fn drm_virtgpu_getparam(&self, file: &FsDescriptor, param: u64) -> Result<u32, DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?
            .clone();
        node.getparam(param).await
    }

    async fn drm_virtgpu_get_caps(
        &self,
        file: &FsDescriptor,
        cap_set_id: u32,
        cap_set_ver: u32,
        max_size: usize,
    ) -> Result<Vec<u8>, DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?
            .clone();
        node.get_caps(cap_set_id, cap_set_ver, max_size).await
    }

    async fn drm_virtgpu_context_init(
        &self,
        file: &FsDescriptor,
        params: Vec<DrmContextInitParam>,
    ) -> Result<(), DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?
            .clone();
        node.context_init(params).await
    }

    async fn drm_virtgpu_create_blob(
        &self,
        file: &FsDescriptor,
        request: DrmBlobCreateRequest,
    ) -> Result<DrmBlobCreateResponse, DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?
            .clone();
        node.create_blob(request).await
    }

    fn drm_virtgpu_resource_info(
        &self,
        file: &FsDescriptor,
        bo_handle: u32,
    ) -> Result<DrmResourceInfo, DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?;
        node.resource_info(bo_handle)
    }

    fn drm_gem_close(&self, file: &FsDescriptor, handle: u32) -> Result<(), DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?;
        node.gem_close(handle)
    }

    fn drm_virtgpu_map(&self, file: &FsDescriptor, handle: u32) -> Result<u64, DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?;
        node.map_offset(handle)
    }

    async fn drm_virtgpu_wait(
        &self,
        file: &FsDescriptor,
        handle: u32,
        flags: u32,
    ) -> Result<(), DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?
            .clone();
        node.wait_bo(handle, flags).await
    }

    async fn drm_virtgpu_execbuffer(
        &self,
        file: &FsDescriptor,
        request: DrmExecbufferRequest<FsDescriptor>,
    ) -> Result<Option<FsDescriptor>, DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?
            .clone();
        let in_fence = match request.in_fence_file {
            Some(in_file) => Some(
                in_file
                    .drm
                    .as_ref()
                    .ok_or(DrmError::Invalid)?
                    .as_sync_file()?
                    .clone(),
            ),
            None => None,
        };
        let out_fence = node
            .execbuffer(
                request.flags,
                request.ring_idx,
                request.command,
                request.bo_handles,
                request.in_syncobjs,
                request.out_syncobjs,
                in_fence,
                request.want_out_fence,
            )
            .await?;
        Ok(out_fence.map(|sync_file| {
            drm_fs_descriptor(
                "anon_inode:sync_file",
                crate::drm::DrmFd::SyncFile(sync_file),
                FsDescriptorFlags::READ,
            )
        }))
    }

    fn drm_prime_handle_to_fd(
        &self,
        file: &FsDescriptor,
        handle: u32,
        flags: u32,
    ) -> Result<FsDescriptor, DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?;
        let dmabuf = node.prime_handle_to_fd(handle)?;
        let mut desc_flags = FsDescriptorFlags::READ;
        if (flags & syscall::DRM_RDWR) != 0 {
            desc_flags |= FsDescriptorFlags::WRITE;
        }
        Ok(drm_fs_descriptor(
            "anon_inode:dmabuf",
            crate::drm::DrmFd::DmaBuf(dmabuf),
            desc_flags,
        ))
    }

    async fn drm_prime_fd_to_handle(
        &self,
        file: &FsDescriptor,
        dmabuf_file: &FsDescriptor,
    ) -> Result<u32, DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?
            .clone();
        let dmabuf = dmabuf_file
            .drm
            .as_ref()
            .ok_or(DrmError::Invalid)?
            .as_dmabuf()?
            .clone();
        node.prime_fd_to_handle(&dmabuf).await
    }

    fn drm_syncobj_create(&self, file: &FsDescriptor, flags: u32) -> Result<u32, DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?;
        node.syncobj_create(flags)
    }

    fn drm_syncobj_destroy(&self, file: &FsDescriptor, handle: u32) -> Result<(), DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?;
        node.syncobj_destroy(handle)
    }

    fn drm_syncobj_handle_to_fd(
        &self,
        file: &FsDescriptor,
        handle: u32,
        flags: u32,
    ) -> Result<FsDescriptor, DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?;
        let exported = node.syncobj_handle_to_fd(handle, flags)?;
        let path = match exported {
            crate::drm::DrmFd::SyncFile(_) => "anon_inode:sync_file",
            _ => "anon_inode:syncobj",
        };
        Ok(drm_fs_descriptor(path, exported, FsDescriptorFlags::READ))
    }

    fn drm_syncobj_fd_to_handle(
        &self,
        file: &FsDescriptor,
        handle: u32,
        flags: u32,
        source: &FsDescriptor,
    ) -> Result<u32, DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?;
        let src = source.drm.as_ref().ok_or(DrmError::Invalid)?;
        node.syncobj_fd_to_handle(handle, flags, src)
    }

    fn drm_syncobj_reset(&self, file: &FsDescriptor, handles: &[u32]) -> Result<(), DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?;
        node.syncobj_reset(handles)
    }

    fn drm_syncobj_signal(&self, file: &FsDescriptor, handles: &[u32]) -> Result<(), DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?;
        node.syncobj_signal(handles)
    }

    fn drm_syncobj_timeline_signal(
        &self,
        file: &FsDescriptor,
        handles: &[u32],
        points: &[u64],
    ) -> Result<(), DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?;
        node.syncobj_timeline_signal(handles, points)
    }

    fn drm_syncobj_query(
        &self,
        file: &FsDescriptor,
        handles: &[u32],
        flags: u32,
    ) -> Result<Vec<u64>, DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?;
        node.syncobj_query(handles, flags)
    }

    fn drm_syncobj_transfer(
        &self,
        file: &FsDescriptor,
        src_handle: u32,
        dst_handle: u32,
        src_point: u64,
        dst_point: u64,
        flags: u32,
    ) -> Result<(), DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?;
        if let Some((dst, point, fence)) =
            node.syncobj_transfer(src_handle, dst_handle, src_point, dst_point, flags)?
        {
            self.shared
                .spawner
                .try_spawn_detached(crate::drm::forward_fence_to_syncobj(dst, point, fence))
                .map_err(|_| DrmError::OutOfMemory)?;
        }
        Ok(())
    }

    async fn drm_syncobj_timeline_wait(
        &self,
        file: &FsDescriptor,
        handles: &[u32],
        points: &[u64],
        timeout_nsec: i64,
        flags: u32,
    ) -> Result<u32, DrmError> {
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?
            .clone();
        let syncobjs = node.syncobj_get_many(handles)?;
        let now = <Self as syscall::Clock>::now_nanos(self);
        let wait_nanos = if timeout_nsec <= 0 {
            0
        } else {
            (timeout_nsec as u64).saturating_sub(now)
        };
        let deadline_fut = core::pin::pin!(async {
            if wait_nanos != 0 {
                self.shared
                    .timer
                    .sleep_for(Duration::from_nanos(wait_nanos))
                    .await;
            }
        });
        let mut kill_wait = self.shared.launched_instance.arm_kill_wait();
        let signal_fut = core::pin::pin!(core::future::poll_fn(|cx| {
            self.shared
                .launched_instance
                .poll_kill_wait(cx, &mut kill_wait)
        }));
        crate::drm::wait_syncobjs(&syncobjs, points, flags, deadline_fut, signal_fut, || false)
            .await
    }

    fn drm_syncobj_eventfd(
        &self,
        file: &FsDescriptor,
        handle: u32,
        point: u64,
        flags: u32,
        eventfd: helios_unix::EventFd,
    ) -> Result<(), DrmError> {
        if (flags & !DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE) != 0 {
            return Err(DrmError::Invalid);
        }
        let node = file
            .drm
            .as_ref()
            .ok_or(DrmError::NotTty)?
            .as_render_node()?;
        let obj = node.syncobj_get(handle)?;
        let wait_available = (flags & DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE) != 0;
        if let Some(fence) = obj.find_fence(point)
            && (wait_available || fence.is_signaled())
        {
            let _ = eventfd.write(1);
            return Ok(());
        }
        self.shared
            .spawner
            .try_spawn_detached(obj.wait_and_signal_eventfd(point, wait_available, eventfd))
            .map_err(|_| DrmError::OutOfMemory)?;
        Ok(())
    }

    fn dmabuf_export_sync_file(
        &self,
        file: &FsDescriptor,
        _flags: u32,
    ) -> Result<FsDescriptor, DrmError> {
        let dmabuf = file.drm.as_ref().ok_or(DrmError::NotTty)?.as_dmabuf()?;
        let sync_file = dmabuf.export_sync_file();
        Ok(drm_fs_descriptor(
            "anon_inode:sync_file",
            crate::drm::DrmFd::SyncFile(sync_file),
            FsDescriptorFlags::READ,
        ))
    }

    fn dmabuf_import_sync_file(
        &self,
        file: &FsDescriptor,
        _flags: u32,
        sync_file: &FsDescriptor,
    ) -> Result<(), DrmError> {
        let dmabuf = file.drm.as_ref().ok_or(DrmError::NotTty)?.as_dmabuf()?;
        let sync_file = sync_file
            .drm
            .as_ref()
            .ok_or(DrmError::Invalid)?
            .as_sync_file()?;
        let exported = dmabuf.import_sync_file(sync_file);
        let _ = materialize_exported_fence(exported, &self.shared.spawner)?;
        Ok(())
    }

    fn sync_file_info(&self, file: &FsDescriptor) -> Result<DrmSyncFileInfo, DrmError> {
        let sync_file = file.drm.as_ref().ok_or(DrmError::NotTty)?.as_sync_file()?;
        Ok(sync_file.file_info())
    }

    fn sync_file_merge(
        &self,
        file: &FsDescriptor,
        other: &FsDescriptor,
        name: [u8; 32],
    ) -> Result<FsDescriptor, DrmError> {
        let left = file.drm.as_ref().ok_or(DrmError::NotTty)?.as_sync_file()?;
        let right = other
            .drm
            .as_ref()
            .ok_or(DrmError::Invalid)?
            .as_sync_file()?;
        let merged = left.merge(right, name);
        Ok(drm_fs_descriptor(
            "anon_inode:sync_file",
            crate::drm::DrmFd::SyncFile(merged),
            FsDescriptorFlags::READ,
        ))
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, Space: UserSpace> System
    for LinuxThreadPlatform<CpuImpl, Net, StorageImpl, VsockImpl, Space>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn realtime_nanos(&self) -> u64 {
        self.shared.clock.lock().system_time_nanos()
    }

    fn set_realtime_nanos(&mut self, nanos: u64) -> Result<(), Denied> {
        if !self.shared.current_user_ns().is_root() {
            return Err(Denied);
        }
        // The right WASIX's `clock_time_set` derives.
        let cap = self.shared.grants.set_wall_clock.as_ref().ok_or(Denied)?;
        self.shared.clock.lock().set_system_time_nanos(cap, nanos);
        Ok(())
    }

    fn cpu_nanos(&self) -> u64 {
        self.shared
            .cpu
            .timebase()
            .ticks_to_nanos(self.thread_cpu_ticks)
    }

    fn process_cpu_nanos(&self) -> u64 {
        self.shared
            .cpu
            .timebase()
            .ticks_to_nanos(self.shared.process_cpu_ticks.load(Ordering::Relaxed))
    }

    fn thread_sys_nanos(&self) -> u64 {
        self.shared
            .cpu
            .timebase()
            .ticks_to_nanos(self.thread_sys_ticks)
    }

    fn process_sys_nanos(&self) -> u64 {
        self.shared
            .cpu
            .timebase()
            .ticks_to_nanos(self.shared.process_sys_ticks.load(Ordering::Relaxed))
    }

    fn max_rss_kib(&self) -> u64 {
        self.shared.current_rss_kib()
    }

    fn syslog_check_authority(&self) -> Result<(), Denied> {
        if self.shared.grants.trace_read.is_some()
            || self.shared.grants.diagnostics_control.is_some()
        {
            Ok(())
        } else {
            Err(Denied)
        }
    }

    fn syslog_buffer_size(&self) -> usize {
        65_536
    }

    fn syslog_unread_size(&self) -> usize {
        let min_ts = self
            .shared
            .syslog_clear_after
            .load(Ordering::Relaxed)
            .max(*self.shared.syslog_cursor.lock());
        self.format_syslog_events(min_ts, usize::MAX).0.len()
    }

    fn syslog_read(&mut self, all: bool, clear: bool, max_bytes: usize) -> Result<Vec<u8>, Denied> {
        if clear {
            if self.shared.grants.diagnostics_control.is_none() {
                return Err(Denied);
            }
        } else {
            self.syslog_check_authority()?;
        }
        let clear_after = self.shared.syslog_clear_after.load(Ordering::Relaxed);
        let min_ts = if all {
            clear_after
        } else {
            clear_after.max(*self.shared.syslog_cursor.lock())
        };
        let (bytes, last_ts) = self.format_syslog_events(min_ts, max_bytes);
        if let Some(ts) = last_ts {
            if !all {
                let mut cursor = self.shared.syslog_cursor.lock();
                if ts > *cursor {
                    *cursor = ts;
                }
            }
            if clear {
                self.shared
                    .syslog_clear_after
                    .fetch_max(ts, Ordering::Relaxed);
            }
        }
        Ok(bytes)
    }

    fn syslog_clear(&mut self) -> Result<(), Denied> {
        if self.shared.grants.diagnostics_control.is_none() {
            return Err(Denied);
        }
        let (_, last_ts) = self.format_syslog_events(0, usize::MAX);
        if let Some(ts) = last_ts {
            self.shared
                .syslog_clear_after
                .fetch_max(ts, Ordering::Relaxed);
            let mut cursor = self.shared.syslog_cursor.lock();
            if ts > *cursor {
                *cursor = ts;
            }
        }
        Ok(())
    }

    fn processor_count(&self) -> u32 {
        u32::try_from(self.shared.cpu.processor_count().max(1)).unwrap_or(u32::MAX)
    }

    fn fill_random(&mut self, output: &mut [u8]) {
        self.entropy
            .fill_secure(self.shared.runtime_state.root_entropy(), output);
    }

    fn memory(&self) -> MemoryTotals {
        let machine = crate::machine_memory();
        MemoryTotals {
            total_bytes: machine.usable_bytes as u64,
            free_bytes: machine.free_bytes as u64,
        }
    }

    fn process_count(&self) -> u32 {
        self.shared.namespaces.pid().process_count()
    }

    fn kernel_version(&self) -> &str {
        concat!("#1 Helios ", env!("CARGO_PKG_VERSION"))
    }

    fn hostname(&self) -> syscall::UtsField {
        self.shared.current_uts().hostname()
    }

    fn domainname(&self) -> syscall::UtsField {
        self.shared.current_uts().domainname()
    }

    fn set_hostname(&mut self, name: syscall::UtsField) -> Result<(), Denied> {
        self.shared.current_uts().set_hostname(name);
        Ok(())
    }

    fn set_domainname(&mut self, name: syscall::UtsField) -> Result<(), Denied> {
        self.shared.current_uts().set_domainname(name);
        Ok(())
    }

    fn can_set_uts(&self, creds: &syscall::Credentials, user_ns: &syscall::UserNamespace) -> bool {
        let uts = self.shared.current_uts();
        user_ns.ns_capable(creds, uts.user_ns(), syscall::CAP_SYS_ADMIN)
    }

    fn unshare_namespaces(
        &mut self,
        flags: u64,
        effective_user_ns: &syscall::UserNamespace,
        new_pid_for_children: Option<&syscall::PidNamespace>,
    ) -> Result<(), u64> {
        self.shared
            .namespaces
            .apply_unshare(flags, effective_user_ns, new_pid_for_children)?;
        self.shared.sync_proc_namespaces();
        Ok(())
    }

    fn setns_namespace(
        &mut self,
        kind: helios_unix::NamespaceKind,
        ns_id: u64,
        caller_creds: &syscall::Credentials,
        caller_user_ns: &syscall::UserNamespace,
        caller_pid_ns: &syscall::PidNamespace,
    ) -> Result<syscall::SetnsOutcome, u64> {
        let outcome = self.shared.namespaces.apply_setns_nsfd(
            kind,
            ns_id,
            caller_creds,
            caller_user_ns,
            caller_pid_ns,
        )?;
        self.shared.sync_proc_namespaces();
        Ok(outcome)
    }

    fn setns_pidfd(
        &mut self,
        pid_ns_id: u64,
        pid: NonZeroU32,
        nstype: u64,
        caller_creds: &syscall::Credentials,
        caller_user_ns: &syscall::UserNamespace,
        caller_pid_ns: &syscall::PidNamespace,
    ) -> Result<syscall::SetnsOutcome, u64> {
        let outcome = self.shared.namespaces.apply_setns_pidfd(
            pid_ns_id,
            pid,
            nstype,
            caller_creds,
            caller_user_ns,
            caller_pid_ns,
        )?;
        self.shared.sync_proc_namespaces();
        Ok(outcome)
    }

    fn serialize_container_slices(&self) {
        let mask = self.shared.container.active_slice_mask();
        self.shared.space.serialize_processors(mask);
    }
}

fn linux_to_network_ip(ip: syscall::IpAddr) -> crate::NetworkIpAddress {
    match ip {
        syscall::IpAddr::V4(octets) => {
            crate::NetworkIpAddress::Ipv4(crate::Ipv4Address::new(octets))
        }
        syscall::IpAddr::V6(octets) => {
            crate::NetworkIpAddress::Ipv6(helios_netstack::Ipv6Address::new(octets))
        }
    }
}

fn network_to_linux_ip(address: crate::NetworkIpAddress) -> syscall::IpAddr {
    match address {
        crate::NetworkIpAddress::Ipv4(addr) => syscall::IpAddr::V4(addr.octets()),
        crate::NetworkIpAddress::Ipv6(addr) => syscall::IpAddr::V6(addr.octets()),
    }
}

fn linux_errno_from_tcp_error(error: crate::TcpError) -> u64 {
    const EACCES: u64 = 13;
    const EIO: u64 = 5;
    match error.detail {
        crate::NetworkErrorDetail::AddressNotAvailable => return syscall::EADDRNOTAVAIL,
        crate::NetworkErrorDetail::TcpRemotePortUnreachable => return syscall::ECONNREFUSED,
        crate::NetworkErrorDetail::TcpRemoteNetworkUnreachable => return syscall::ENETUNREACH,
        crate::NetworkErrorDetail::TcpRemoteHostUnreachable => return syscall::EHOSTUNREACH,
        crate::NetworkErrorDetail::TcpRemoteCommunicationProhibited => return EACCES,
        crate::NetworkErrorDetail::TcpClosedDuringConnect => return syscall::ECONNREFUSED,
        crate::NetworkErrorDetail::TcpListenStartFailed => return syscall::EADDRINUSE,
        crate::NetworkErrorDetail::TcpNoLongerWritable => return syscall::EPIPE,
        _ => {}
    }
    match error.kind {
        crate::TcpErrorKind::UnresolvedHost => syscall::EHOSTUNREACH,
        crate::TcpErrorKind::Timeout => syscall::ETIMEDOUT,
        crate::TcpErrorKind::ConnectionReset => syscall::ECONNRESET,
        crate::TcpErrorKind::ConnectionAborted => syscall::ECONNABORTED,
        crate::TcpErrorKind::PermissionDenied => EACCES,
        crate::TcpErrorKind::Unavailable => syscall::ENETDOWN,
        crate::TcpErrorKind::Internal => EIO,
    }
}

fn linux_errno_from_udp_error(error: crate::UdpError) -> u64 {
    const EACCES: u64 = 13;
    const EIO: u64 = 5;
    const EINVAL: u64 = 22;
    const EOPNOTSUPP: u64 = 95;
    match error.detail {
        crate::NetworkErrorDetail::AddressNotAvailable
        | crate::NetworkErrorDetail::UdpMulticastInterfaceUnavailable => {
            return syscall::EADDRNOTAVAIL;
        }
        crate::NetworkErrorDetail::UdpInterfaceUnavailable => return syscall::ENODEV,
        crate::NetworkErrorDetail::UdpPortInUse => return syscall::EADDRINUSE,
        crate::NetworkErrorDetail::UdpDatagramTooLarge => return syscall::EMSGSIZE,
        crate::NetworkErrorDetail::UdpRemotePortUnreachable => return syscall::ECONNREFUSED,
        crate::NetworkErrorDetail::UdpRemoteNetworkUnreachable => return syscall::ENETUNREACH,
        crate::NetworkErrorDetail::UdpRemoteHostUnreachable => return syscall::EHOSTUNREACH,
        crate::NetworkErrorDetail::UdpRemoteCommunicationProhibited => return EACCES,
        crate::NetworkErrorDetail::UnsupportedAddressFamily => return syscall::EAFNOSUPPORT,
        crate::NetworkErrorDetail::UdpMulticastJoinFailed
        | crate::NetworkErrorDetail::UdpMulticastLeaveFailed => return EINVAL,
        _ => {}
    }
    match error.kind {
        crate::UdpErrorKind::UnresolvedHost => syscall::EHOSTUNREACH,
        crate::UdpErrorKind::Unsupported => EOPNOTSUPP,
        crate::UdpErrorKind::Timeout => syscall::ETIMEDOUT,
        crate::UdpErrorKind::PermissionDenied => EACCES,
        crate::UdpErrorKind::Unavailable => syscall::ENETDOWN,
        crate::UdpErrorKind::Internal => EIO,
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, Space: UserSpace>
    syscall::Network<crate::UnixNetwork<Net, VsockImpl>>
    for LinuxThreadPlatform<CpuImpl, Net, StorageImpl, VsockImpl, Space>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn to_ip(&self, address: crate::NetworkIpAddress) -> syscall::IpAddr {
        network_to_linux_ip(address)
    }

    fn encode_ip(&self, ip: syscall::IpAddr) -> crate::NetworkIpAddress {
        linux_to_network_ip(ip)
    }

    fn check_tcp_open(&self) -> Result<(), u64> {
        const EACCES: u64 = 13;
        if self.shared.grants.tcp.is_none() {
            return Err(EACCES);
        }
        if self.shared.runtime_state.network_service().is_none() {
            return Err(syscall::ENETDOWN);
        }
        Ok(())
    }

    fn check_udp_open(&self) -> Result<(), u64> {
        const EACCES: u64 = 13;
        if self.shared.grants.udp.is_none() {
            return Err(EACCES);
        }
        if self.shared.runtime_state.network_service().is_none() {
            return Err(syscall::ENETDOWN);
        }
        Ok(())
    }

    fn check_tcp_bind(&self, local_port: u16) -> Result<(), u64> {
        const EACCES: u64 = 13;
        self.check_tcp_open()?;
        if local_port != 0 && local_port < 1024 && self.shared.grants.privileged_bind.is_none() {
            return Err(EACCES);
        }
        Ok(())
    }

    fn check_udp_bind(&self, local_port: u16) -> Result<(), u64> {
        const EACCES: u64 = 13;
        self.check_udp_open()?;
        if local_port != 0 && local_port < 1024 && self.shared.grants.privileged_bind.is_none() {
            return Err(EACCES);
        }
        Ok(())
    }

    async fn tcp_listen(
        &self,
        local: syscall::SocketAddr,
        backlog: u16,
        hop_limit: u8,
    ) -> Result<
        (
            Arc<OwnedTcpListener<crate::UnixNetwork<Net, VsockImpl>>>,
            u16,
        ),
        u64,
    > {
        self.check_tcp_bind(local.port)?;
        if !self.shared.current_net().allows_bind_ip(local.ip) {
            return Err(syscall::EADDRNOTAVAIL);
        }
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let bound = service
            .tcp_listen(
                linux_to_network_ip(local.ip),
                local.port,
                backlog,
                hop_limit,
            )
            .await
            .map_err(linux_errno_from_tcp_error)?;
        let owned = OwnedTcpListener::new(crate::UnixNetwork::new(service), bound.listener);
        Ok((owned, bound.local_port))
    }

    async fn tcp_accept(
        &self,
        listener: Net::TcpListener,
        timeout_nanos: u64,
    ) -> Result<
        (
            Arc<OwnedTcpStream<crate::UnixNetwork<Net, VsockImpl>>>,
            syscall::SocketAddr,
        ),
        u64,
    > {
        // Possessing a pre-bound TCP listener descriptor (e.g. inherited at
        // `fd = 3+`) is itself the capability to accept connections on it.
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let accepted = service
            .tcp_accept(listener, timeout_nanos)
            .await
            .map_err(linux_errno_from_tcp_error)?;
        let owned = OwnedTcpStream::new(crate::UnixNetwork::new(service), accepted.stream);
        Ok((
            owned,
            syscall::SocketAddr {
                ip: network_to_linux_ip(accepted.address),
                port: accepted.port,
            },
        ))
    }

    async fn tcp_connect(
        &self,
        remote: syscall::SocketAddr,
        local_port: u16,
        hop_limit: u8,
        timeout_nanos: u64,
    ) -> Result<Arc<OwnedTcpStream<crate::UnixNetwork<Net, VsockImpl>>>, u64> {
        self.check_tcp_open()?;
        if !self.shared.current_net().allows_remote_ip(remote.ip) {
            return Err(syscall::ENETUNREACH);
        }
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let stream = service
            .tcp_connect_address(
                linux_to_network_ip(remote.ip),
                remote.port,
                local_port,
                hop_limit,
                helios_hal::cpu::current_processor(),
                timeout_nanos,
            )
            .await
            .map_err(linux_errno_from_tcp_error)?;
        Ok(OwnedTcpStream::new(
            crate::UnixNetwork::new(service),
            stream,
        ))
    }

    async fn tcp_connect_start(
        &self,
        remote: syscall::SocketAddr,
        local_port: u16,
        hop_limit: u8,
    ) -> Result<
        (
            Arc<OwnedTcpStream<crate::UnixNetwork<Net, VsockImpl>>>,
            syscall::ConnectProgress,
        ),
        u64,
    > {
        self.check_tcp_open()?;
        if !self.shared.current_net().allows_remote_ip(remote.ip) {
            return Err(syscall::ENETUNREACH);
        }
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let (stream, progress) = service
            .tcp_connect_start(
                linux_to_network_ip(remote.ip),
                remote.port,
                local_port,
                hop_limit,
            )
            .await
            .map_err(linux_errno_from_tcp_error)?;
        let owned = OwnedTcpStream::new(crate::UnixNetwork::new(service), stream);
        let progress = match progress {
            crate::TcpConnectPoll::Pending => syscall::ConnectProgress::Pending,
            crate::TcpConnectPoll::Connected => syscall::ConnectProgress::Connected,
        };
        Ok((owned, progress))
    }

    async fn tcp_connect_poll(
        &self,
        stream: Net::TcpStream,
    ) -> Result<syscall::ConnectProgress, u64> {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        match service
            .tcp_connect_poll(stream)
            .await
            .map_err(linux_errno_from_tcp_error)?
        {
            crate::TcpConnectPoll::Pending => Ok(syscall::ConnectProgress::Pending),
            crate::TcpConnectPoll::Connected => Ok(syscall::ConnectProgress::Connected),
        }
    }

    fn tcp_local_endpoint(
        &self,
        stream: Net::TcpStream,
    ) -> Result<Option<syscall::SocketAddr>, u64> {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        Ok(service
            .tcp_local_endpoint(stream)
            .map_err(linux_errno_from_tcp_error)?
            .map(|(ip, port)| syscall::SocketAddr {
                ip: network_to_linux_ip(ip),
                port,
            }))
    }

    fn tcp_set_hop_limit(&self, stream: Net::TcpStream, hop_limit: u8) -> Result<(), u64> {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        service
            .tcp_set_hop_limit(stream, hop_limit)
            .map_err(linux_errno_from_tcp_error)
    }

    fn tcp_listener_set_hop_limit(
        &self,
        listener: Net::TcpListener,
        hop_limit: u8,
    ) -> Result<(), u64> {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        service
            .tcp_listener_set_hop_limit(listener, hop_limit)
            .map_err(linux_errno_from_tcp_error)
    }

    async fn tcp_read(
        &self,
        stream: Net::TcpStream,
        max_bytes: u32,
        timeout_nanos: u64,
        peek: bool,
    ) -> Result<Option<Bytes>, u64> {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        if !peek {
            return service
                .tcp_read(stream, max_bytes, timeout_nanos)
                .await
                .map_err(linux_errno_from_tcp_error);
        }
        let cap = (max_bytes as usize).min(65_536);
        let mut storage = alloc::vec![0u8; cap];
        let ranges = [(0usize, storage.len())];
        // SAFETY: `storage` is a live, exclusively owned heap buffer that stays
        // in place for the duration of `tcp_peek_into`, and no page of it can
        // be swapped out (`residency = None`).
        let mut buffer = unsafe {
            crate::RegisteredTcpReadBuffer::new(storage.as_mut_ptr() as usize, &ranges, None)
        };
        match service
            .tcp_peek_into(stream, &mut buffer, timeout_nanos)
            .await
            .map_err(linux_errno_from_tcp_error)?
        {
            crate::TcpReadInto::Data(n) => {
                storage.truncate(n);
                Ok(Some(Bytes::from(storage)))
            }
            crate::TcpReadInto::Eof => Ok(None),
            crate::TcpReadInto::PageLost(_) => Err(5),
        }
    }

    async fn tcp_write(
        &self,
        stream: Net::TcpStream,
        bytes: Bytes,
        timeout_nanos: u64,
    ) -> Result<usize, u64> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let len = bytes.len().min(helios_netstack::TCP_TRANSMIT_BUFFER_BYTES);
        match service.tcp_payload(len, |piece| piece.copy_from_slice(&bytes[..len])) {
            Ok(payload) => service
                .tcp_write_some_bytes(stream, payload, timeout_nanos)
                .await
                .map_err(linux_errno_from_tcp_error),
            Err(error)
                if matches!(
                    error.detail,
                    crate::NetworkErrorDetail::TransmitMemoryReplenishing
                        | crate::NetworkErrorDetail::TransmitMemoryExhausted
                ) =>
            {
                if timeout_nanos == 0 {
                    return Err(syscall::ETIMEDOUT);
                }
                let pieces = service.tcp_payload_pieces(len, |offset, piece| {
                    piece.copy_from_slice(&bytes[offset..][..piece.len()]);
                });
                service
                    .tcp_write_all(stream, pieces, timeout_nanos)
                    .await
                    .map(|()| len)
                    .map_err(linux_errno_from_tcp_error)
            }
            Err(error) => Err(linux_errno_from_tcp_error(error)),
        }
    }

    async fn tcp_shutdown_send(&self, stream: Net::TcpStream) -> Result<(), u64> {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        service
            .tcp_shutdown_send(stream)
            .await
            .map_err(linux_errno_from_tcp_error)
    }

    async fn tcp_readiness(&self, stream: Net::TcpStream) -> Result<syscall::SocketReady, u64> {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let r = service
            .tcp_readiness(stream)
            .await
            .map_err(linux_errno_from_tcp_error)?;
        Ok(syscall::SocketReady {
            readable: r.readable,
            writable: r.writable,
            hangup: r.hangup,
            error: r.error,
        })
    }

    async fn tcp_listener_readiness(
        &self,
        listener: Net::TcpListener,
    ) -> Result<syscall::SocketReady, u64> {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let r = service
            .tcp_listener_readiness(listener)
            .await
            .map_err(linux_errno_from_tcp_error)?;
        Ok(syscall::SocketReady {
            readable: r.readable,
            writable: r.writable,
            hangup: r.hangup,
            error: r.error,
        })
    }

    async fn udp_bind(
        &self,
        local: syscall::SocketAddr,
        hop_limit: u8,
    ) -> Result<(Arc<OwnedUdpSocket<crate::UnixNetwork<Net, VsockImpl>>>, u16), u64> {
        self.check_udp_bind(local.port)?;
        if !self.shared.current_net().allows_bind_ip(local.ip) {
            return Err(syscall::EADDRNOTAVAIL);
        }
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let bound = service
            .udp_bind(linux_to_network_ip(local.ip), local.port)
            .await
            .map_err(linux_errno_from_udp_error)?;
        let owned = OwnedUdpSocket::new(crate::UnixNetwork::new(service.clone()), bound.socket);
        service
            .udp_set_hop_limit(bound.socket, hop_limit)
            .map_err(linux_errno_from_udp_error)?;
        Ok((owned, bound.local_port))
    }

    fn udp_connect(&self, socket: Net::UdpSocket, remote: syscall::SocketAddr) -> Result<(), u64> {
        self.check_udp_open()?;
        if !self.shared.current_net().allows_remote_ip(remote.ip) {
            return Err(syscall::ENETUNREACH);
        }
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        service
            .udp_connect(socket, linux_to_network_ip(remote.ip), remote.port)
            .map_err(linux_errno_from_udp_error)
    }

    fn udp_disconnect(&self, socket: Net::UdpSocket) -> Result<(), u64> {
        self.check_udp_open()?;
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        service
            .udp_disconnect(socket)
            .map_err(linux_errno_from_udp_error)
    }

    fn udp_set_hop_limit(&self, socket: Net::UdpSocket, hop_limit: u8) -> Result<(), u64> {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        service
            .udp_set_hop_limit(socket, hop_limit)
            .map_err(linux_errno_from_udp_error)
    }

    fn udp_set_recverr(
        &self,
        socket: Net::UdpSocket,
        ipv6: bool,
        enabled: bool,
    ) -> Result<(), u64> {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        service
            .udp_set_recverr(socket, ipv6, enabled)
            .map_err(linux_errno_from_udp_error)
    }

    fn udp_set_pmtu_discover(
        &self,
        socket: Net::UdpSocket,
        mode: helios_unix::PmtuDiscoverMode,
    ) -> Result<(), u64> {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let mapped = match mode {
            helios_unix::PmtuDiscoverMode::Dont => helios_netstack::PmtuDiscover::Dont,
            helios_unix::PmtuDiscoverMode::Want => helios_netstack::PmtuDiscover::Want,
            helios_unix::PmtuDiscoverMode::Do => helios_netstack::PmtuDiscover::Do,
            helios_unix::PmtuDiscoverMode::Probe => helios_netstack::PmtuDiscover::Probe,
            helios_unix::PmtuDiscoverMode::Interface => helios_netstack::PmtuDiscover::Interface,
            helios_unix::PmtuDiscoverMode::Omit => helios_netstack::PmtuDiscover::Omit,
        };
        service
            .udp_set_pmtu_discover(socket, mapped)
            .map_err(linux_errno_from_udp_error)
    }

    fn udp_mtu(&self, socket: Net::UdpSocket) -> Result<Option<u32>, u64> {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        service.udp_mtu(socket).map_err(linux_errno_from_udp_error)
    }

    async fn udp_send<'a>(
        &'a self,
        socket: Net::UdpSocket,
        remote: syscall::SocketAddr,
        bytes: &'a [u8],
        timeout_nanos: u64,
    ) -> Result<usize, u64> {
        self.check_udp_open()?;
        if !self.shared.current_net().allows_remote_ip(remote.ip) {
            return Err(syscall::ENETUNREACH);
        }
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let sent = service
            .udp_send_address(
                socket,
                linux_to_network_ip(remote.ip),
                remote.port,
                bytes,
                timeout_nanos,
            )
            .await
            .map_err(linux_errno_from_udp_error)?;
        Ok(sent as usize)
    }

    async fn udp_send_with_info<'a>(
        &'a self,
        socket: Net::UdpSocket,
        remote: syscall::SocketAddr,
        info: syscall::UdpSendInfo,
        bytes: &'a [u8],
        timeout_nanos: u64,
    ) -> Result<usize, u64> {
        self.check_udp_open()?;
        let net = self.shared.current_net();
        if !net.allows_remote_ip(remote.ip) {
            return Err(syscall::ENETUNREACH);
        }
        if let Some(src) = info.source
            && !net.allows_bind_ip(src)
        {
            return Err(syscall::EADDRNOTAVAIL);
        }
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let sent = service
            .udp_send_address_from(
                socket,
                info.source.map(linux_to_network_ip),
                info.ifindex,
                linux_to_network_ip(remote.ip),
                remote.port,
                bytes,
                timeout_nanos,
            )
            .await
            .map_err(linux_errno_from_udp_error)?;
        Ok(sent as usize)
    }

    async fn udp_receive(
        &self,
        socket: Net::UdpSocket,
        max_bytes: u32,
        timeout_nanos: u64,
        peek: bool,
    ) -> Result<Option<(Bytes, syscall::SocketAddr, usize)>, u64> {
        self.udp_receive_with_pktinfo(socket, max_bytes, timeout_nanos, peek)
            .await
            .map(|opt| opt.map(|p| (p.data, p.peer, p.original_len)))
    }

    async fn udp_receive_with_pktinfo(
        &self,
        socket: Net::UdpSocket,
        max_bytes: u32,
        timeout_nanos: u64,
        peek: bool,
    ) -> Result<Option<syscall::UdpRecvPacket>, u64> {
        self.check_udp_open()?;
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let datagram = if peek {
            service
                .udp_peek(socket, max_bytes, timeout_nanos)
                .await
                .map_err(linux_errno_from_udp_error)?
        } else {
            service
                .udp_receive(socket, max_bytes, timeout_nanos)
                .await
                .map_err(linux_errno_from_udp_error)?
        };
        Ok(datagram.map(|d| syscall::UdpRecvPacket {
            data: d.bytes,
            peer: syscall::SocketAddr {
                ip: network_to_linux_ip(d.address),
                port: d.port,
            },
            original_len: d.original_len,
            pktinfo: Some(syscall::UdpPktInfo {
                destination: network_to_linux_ip(d.destination),
                local_address: network_to_linux_ip(d.local_address),
                ifindex: d.ifindex,
            }),
        }))
    }

    async fn udp_recv_errqueue(
        &self,
        socket: Net::UdpSocket,
        max_bytes: u32,
        peek: bool,
    ) -> Result<Option<syscall::UdpRecvError>, u64> {
        self.check_udp_open()?;
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let entry = service
            .udp_take_extended_error(socket, max_bytes, peek)
            .await
            .map_err(linux_errno_from_udp_error)?;
        Ok(entry.map(|e| {
            const EACCES: u32 = 13;
            let errno = match e.kind {
                helios_netstack::UdpExtendedErrorKind::NetworkUnreachable => {
                    syscall::ENETUNREACH as u32
                }
                helios_netstack::UdpExtendedErrorKind::HostUnreachable => {
                    syscall::EHOSTUNREACH as u32
                }
                helios_netstack::UdpExtendedErrorKind::ProtocolUnreachable => {
                    syscall::ENOPROTOOPT as u32
                }
                helios_netstack::UdpExtendedErrorKind::PortUnreachable => {
                    syscall::ECONNREFUSED as u32
                }
                helios_netstack::UdpExtendedErrorKind::CommunicationProhibited => EACCES,
                helios_netstack::UdpExtendedErrorKind::MessageTooBig => syscall::EMSGSIZE as u32,
                helios_netstack::UdpExtendedErrorKind::TimeExceeded => syscall::EHOSTUNREACH as u32,
            };
            syscall::UdpRecvError {
                errno,
                origin: e.origin as u8,
                icmp_type: e.icmp_type,
                icmp_code: e.icmp_code,
                info: e.info,
                data: 0,
                offender: network_to_linux_ip(e.offender),
                offender_ifindex: e.offender_ifindex,
                peer: syscall::SocketAddr {
                    ip: network_to_linux_ip(e.original_destination),
                    port: e.original_destination_port,
                },
                payload: e.payload,
                original_len: e.original_len,
            }
        }))
    }

    async fn udp_readiness(&self, socket: Net::UdpSocket) -> Result<syscall::SocketReady, u64> {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let r = service
            .udp_readiness(socket)
            .await
            .map_err(linux_errno_from_udp_error)?;
        Ok(syscall::SocketReady {
            readable: r.readable,
            writable: r.writable,
            hangup: r.hangup,
            error: r.error,
        })
    }

    fn check_multicast_v4(&self) -> Result<(), u64> {
        const EACCES: u64 = 13;
        if self.shared.grants.multicast.is_none() {
            return Err(EACCES);
        }
        self.check_udp_open()
    }

    async fn udp_join_multicast_v4(
        &self,
        socket: Net::UdpSocket,
        group: [u8; 4],
        interface: [u8; 4],
    ) -> Result<(), u64> {
        self.check_multicast_v4()?;
        if !self.shared.current_net().is_root() {
            return Err(syscall::ENETUNREACH);
        }
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        service
            .udp_join_multicast_v4(
                socket,
                crate::Ipv4Address::new(group),
                crate::Ipv4Address::new(interface),
            )
            .await
            .map_err(linux_errno_from_udp_error)
    }

    async fn udp_leave_multicast_v4(
        &self,
        socket: Net::UdpSocket,
        group: [u8; 4],
        interface: [u8; 4],
    ) -> Result<(), u64> {
        self.check_multicast_v4()?;
        if !self.shared.current_net().is_root() {
            return Err(syscall::ENETUNREACH);
        }
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        service
            .udp_leave_multicast_v4(
                socket,
                crate::Ipv4Address::new(group),
                crate::Ipv4Address::new(interface),
            )
            .await
            .map_err(linux_errno_from_udp_error)
    }

    fn check_multicast_v6(&self) -> Result<(), u64> {
        const EACCES: u64 = 13;
        if self.shared.grants.multicast.is_none() {
            return Err(EACCES);
        }
        self.check_udp_open()
    }

    async fn interface_mac(&self) -> Result<[u8; 6], u64> {
        if !self.shared.current_net().is_root() {
            return Ok([0; 6]);
        }
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        service
            .mac_address(NetworkPortId::new(0))
            .await
            .map(crate::MacAddress::octets)
            .map_err(linux_errno_from_control_error)
    }

    async fn list_ipv4_addresses(&self) -> Result<Vec<syscall::Ipv4InterfaceAddress>, u64> {
        if !self.shared.current_net().is_root() {
            return Ok(alloc::vec![syscall::Ipv4InterfaceAddress {
                address: [127, 0, 0, 1],
                prefix: 8,
            }]);
        }
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let addrs = service
            .list_addresses(NetworkPortId::new(0))
            .await
            .map_err(linux_errno_from_control_error)?;
        Ok(addrs
            .into_iter()
            .map(|cidr| syscall::Ipv4InterfaceAddress {
                address: cidr.address().octets(),
                prefix: cidr.prefix_len(),
            })
            .collect())
    }

    async fn add_ipv4_address(&self, address: syscall::Ipv4InterfaceAddress) -> Result<(), u64> {
        self.check_net_admin()?;
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let cidr = KernelIpv4Cidr::new(crate::Ipv4Address::new(address.address), address.prefix);
        service
            .add_address(NetworkPortId::new(0), cidr)
            .await
            .map_err(linux_errno_from_control_error)
    }

    async fn remove_ipv4_address(&self, address: syscall::Ipv4InterfaceAddress) -> Result<(), u64> {
        self.check_net_admin()?;
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let cidr = KernelIpv4Cidr::new(crate::Ipv4Address::new(address.address), address.prefix);
        service
            .remove_address(NetworkPortId::new(0), cidr)
            .await
            .map_err(linux_errno_from_control_error)
    }

    async fn list_ipv4_routes(&self) -> Result<Vec<syscall::Ipv4RouteEntry>, u64> {
        if !self.shared.current_net().is_root() {
            return Ok(Vec::new());
        }
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let routes = service
            .list_routes(NetworkPortId::new(0))
            .await
            .map_err(linux_errno_from_control_error)?;
        Ok(routes
            .into_iter()
            .map(|route| {
                let gw = route.gateway().octets();
                syscall::Ipv4RouteEntry {
                    destination: route.destination().address().octets(),
                    prefix: route.destination().prefix_len(),
                    gateway: if gw == [0, 0, 0, 0] { None } else { Some(gw) },
                }
            })
            .collect())
    }

    async fn add_ipv4_route(&self, route: syscall::Ipv4RouteEntry) -> Result<(), u64> {
        self.check_net_admin()?;
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let cidr = KernelIpv4Cidr::new(crate::Ipv4Address::new(route.destination), route.prefix);
        let gw = crate::Ipv4Address::new(route.gateway.unwrap_or([0, 0, 0, 0]));
        service
            .add_route(NetworkPortId::new(0), KernelIpv4Route::new(cidr, gw))
            .await
            .map_err(linux_errno_from_control_error)
    }

    async fn remove_ipv4_route(&self, route: syscall::Ipv4RouteEntry) -> Result<(), u64> {
        self.check_net_admin()?;
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let cidr = KernelIpv4Cidr::new(crate::Ipv4Address::new(route.destination), route.prefix);
        let gw = crate::Ipv4Address::new(route.gateway.unwrap_or([0, 0, 0, 0]));
        service
            .remove_route(NetworkPortId::new(0), KernelIpv4Route::new(cidr, gw))
            .await
            .map_err(linux_errno_from_control_error)
    }

    fn check_net_admin(&self) -> Result<(), u64> {
        const EPERM: u64 = 1;
        if !self.shared.current_net().is_root() || self.shared.grants.network_admin.is_none() {
            return Err(EPERM);
        }
        Ok(())
    }

    fn packet_open(
        &self,
        protocol: u16,
    ) -> Result<Arc<helios_unix::OwnedPacketSocket<crate::UnixNetwork<Net, VsockImpl>>>, u64> {
        self.check_net_admin()?;
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let id = service
            .packet_open(protocol)
            .map_err(linux_errno_from_udp_error)?;
        Ok(helios_unix::OwnedPacketSocket::new(
            crate::UnixNetwork::new(service),
            id,
        ))
    }

    fn packet_bind(&self, socket: u64, protocol: u16, ifindex: u32) -> Result<(), u64> {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        service
            .packet_bind(socket, protocol, ifindex)
            .map_err(linux_errno_from_udp_error)
    }

    async fn packet_send<'a>(
        &'a self,
        socket: u64,
        ifindex: u32,
        frame: &'a [u8],
    ) -> Result<usize, u64> {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        service
            .packet_send(socket, ifindex, frame)
            .await
            .map_err(linux_errno_from_udp_error)
    }

    async fn packet_receive(
        &self,
        socket: u64,
        max_bytes: u32,
        timeout_nanos: u64,
        peek: bool,
    ) -> Result<Option<syscall::PacketFrameData>, u64> {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let frame = service
            .packet_receive(socket, max_bytes, timeout_nanos, peek)
            .await
            .map_err(linux_errno_from_udp_error)?;
        Ok(frame.map(|f| syscall::PacketFrameData {
            ifindex: f.ifindex,
            protocol: f.protocol,
            bytes: f.bytes,
            original_len: f.original_len,
        }))
    }

    async fn packet_readiness(&self, socket: u64) -> Result<syscall::SocketReady, u64> {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let ready = service
            .packet_readiness(socket)
            .await
            .map_err(linux_errno_from_udp_error)?;
        Ok(syscall::SocketReady {
            readable: ready.readable,
            writable: ready.writable,
            hangup: ready.hangup,
            error: ready.error,
        })
    }

    fn check_icmp_open(&self, is_raw: bool) -> Result<(), u64> {
        const EPERM: u64 = 1;
        const EACCES: u64 = 13;
        if is_raw {
            if self.shared.grants.network_admin.is_none() {
                return Err(EPERM);
            }
        } else if self.shared.grants.udp.is_none() {
            return Err(EACCES);
        }
        if self.shared.runtime_state.network_service().is_none() {
            return Err(syscall::ENETDOWN);
        }
        Ok(())
    }

    fn icmp_open(
        &self,
        family: helios_unix::SocketFamily,
        is_raw: bool,
    ) -> Result<
        (
            Arc<helios_unix::OwnedIcmpSocket<crate::UnixNetwork<Net, VsockImpl>>>,
            u16,
        ),
        u64,
    > {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let ipv6 = family == helios_unix::SocketFamily::Ipv6;
        let (id, local_id) = service
            .icmp_open(ipv6, is_raw)
            .map_err(linux_errno_from_udp_error)?;
        Ok((
            helios_unix::OwnedIcmpSocket::new(crate::UnixNetwork::new(service), id),
            local_id,
        ))
    }

    fn icmp_bind(&self, socket: u64, requested_id: u16) -> Result<u16, u64> {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        service
            .icmp_bind(socket, requested_id)
            .map_err(linux_errno_from_udp_error)
    }

    async fn icmp_send<'a>(
        &'a self,
        socket: u64,
        destination: syscall::IpAddr,
        identifier: u16,
        sequence: u16,
        payload: &'a [u8],
        hop_limit: u8,
    ) -> Result<(), u64> {
        if !self.shared.current_net().allows_remote_ip(destination) {
            return Err(syscall::ENETUNREACH);
        }
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        service
            .icmp_send(
                socket,
                linux_to_network_ip(destination),
                identifier,
                sequence,
                payload,
                hop_limit,
            )
            .await
            .map_err(linux_errno_from_udp_error)
    }

    async fn icmp_receive(
        &self,
        socket: u64,
        timeout_nanos: u64,
        peek: bool,
    ) -> Result<Option<syscall::IcmpDatagram>, u64> {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let datagram = service
            .icmp_receive(socket, timeout_nanos, peek)
            .await
            .map_err(linux_errno_from_udp_error)?;
        Ok(datagram.map(|d| syscall::IcmpDatagram {
            source: network_to_linux_ip(d.source),
            destination: network_to_linux_ip(d.destination),
            ttl: d.ttl,
            payload: d.payload,
        }))
    }

    async fn icmp_readiness(&self, socket: u64) -> Result<syscall::SocketReady, u64> {
        let service = self
            .shared
            .runtime_state
            .network_service()
            .ok_or(syscall::ENETDOWN)?;
        let ready = service
            .icmp_readiness(socket)
            .await
            .map_err(linux_errno_from_udp_error)?;
        Ok(syscall::SocketReady {
            readable: ready.readable,
            writable: ready.writable,
            hangup: ready.hangup,
            error: ready.error,
        })
    }

    async fn vsock_accept(
        &self,
        listener: u64,
        timeout_nanos: u64,
    ) -> Result<syscall::AcceptedVsockStream<crate::UnixNetwork<Net, VsockImpl>>, u64> {
        let vsock = self
            .shared
            .runtime_state
            .vsock_service()
            .ok_or(syscall::ENETDOWN)?;
        let listener_id = crate::VsockListenerId::from_u64(listener);
        let stream_id = if timeout_nanos == 0 {
            vsock
                .try_accept(listener_id)
                .map_err(linux_errno_from_vsock_error)?
                .ok_or(syscall::EAGAIN)?
        } else {
            vsock
                .accept(listener_id, timeout_nanos)
                .await
                .map_err(linux_errno_from_vsock_error)?
        };
        let local = vsock
            .local(stream_id)
            .map_err(linux_errno_from_vsock_error)?;
        let peer = vsock
            .peer(stream_id)
            .map_err(linux_errno_from_vsock_error)?;
        let net = crate::UnixNetwork::with_vsock(
            self.shared.runtime_state.network_service(),
            Some(vsock),
        );
        let owned = OwnedVsockStream::new(net, stream_id.as_u64());
        Ok(syscall::AcceptedVsockStream {
            stream: owned,
            local_cid: local.cid as u32,
            local_port: local.port,
            peer_cid: peer.cid as u32,
            peer_port: peer.port,
        })
    }

    async fn vsock_read(
        &self,
        stream: u64,
        max_bytes: usize,
        timeout_nanos: u64,
    ) -> Result<Option<Bytes>, u64> {
        let vsock = self
            .shared
            .runtime_state
            .vsock_service()
            .ok_or(syscall::ENETDOWN)?;
        let bytes = vsock
            .read(
                crate::VsockStreamId::from_u64(stream),
                max_bytes,
                timeout_nanos,
            )
            .await
            .map_err(linux_errno_from_vsock_error)?;
        Ok(bytes.map(Bytes::from))
    }

    async fn vsock_write(
        &self,
        stream: u64,
        bytes: Bytes,
        timeout_nanos: u64,
    ) -> Result<usize, u64> {
        let vsock = self
            .shared
            .runtime_state
            .vsock_service()
            .ok_or(syscall::ENETDOWN)?;
        vsock
            .write(
                crate::VsockStreamId::from_u64(stream),
                &bytes,
                timeout_nanos,
            )
            .await
            .map_err(linux_errno_from_vsock_error)
    }

    async fn vsock_shutdown(&self, stream: u64, read: bool, write: bool) -> Result<(), u64> {
        let vsock = self
            .shared
            .runtime_state
            .vsock_service()
            .ok_or(syscall::ENETDOWN)?;
        vsock
            .shutdown(
                crate::VsockStreamId::from_u64(stream),
                helios_hal::vsock::VsockShutdown {
                    receive: read,
                    send: write,
                },
            )
            .await
            .map_err(linux_errno_from_vsock_error)
    }

    async fn vsock_listener_readiness(&self, listener: u64) -> Result<syscall::SocketReady, u64> {
        let vsock = self
            .shared
            .runtime_state
            .vsock_service()
            .ok_or(syscall::ENETDOWN)?;
        let readable = vsock
            .listener_readable(crate::VsockListenerId::from_u64(listener))
            .map_err(linux_errno_from_vsock_error)?;
        Ok(syscall::SocketReady {
            readable,
            writable: false,
            hangup: false,
            error: false,
        })
    }

    async fn vsock_stream_readiness(&self, stream: u64) -> Result<syscall::SocketReady, u64> {
        let vsock = self
            .shared
            .runtime_state
            .vsock_service()
            .ok_or(syscall::ENETDOWN)?;
        let ready = vsock
            .stream_readiness(crate::VsockStreamId::from_u64(stream))
            .map_err(linux_errno_from_vsock_error)?;
        Ok(syscall::SocketReady {
            readable: ready.readable,
            writable: ready.writable,
            hangup: ready.hangup,
            error: ready.error,
        })
    }

    fn has_unix_bridge(&self, path: &str) -> bool {
        self.shared.container.socket_bridge(path).is_some()
    }

    async fn unix_bridge_connect(
        &self,
        path: &str,
        nonblocking: bool,
    ) -> Result<
        (
            alloc::sync::Arc<helios_unix::OwnedUnixBridge<crate::UnixNetwork<Net, VsockImpl>>>,
            helios_unix::UnixCredentials,
        ),
        u64,
    > {
        let connector = self
            .shared
            .container
            .socket_bridge(path)
            .ok_or(syscall::ENOENT)?
            .clone();
        let endpoint = if nonblocking {
            connector.try_connect().map_err(|err| match err {
                crate::IpcConnectError::Refused => syscall::ECONNREFUSED,
                crate::IpcConnectError::WouldBlock => syscall::EAGAIN,
            })?
        } else {
            connector
                .connect()
                .await
                .map_err(|_| syscall::ECONNREFUSED)?
        };
        let bridges = self.shared.container.unix_bridges();
        let (stream_id, read_notify, write_notify) = bridges.insert(endpoint);
        let net = crate::UnixNetwork::with_unix_bridges(bridges.clone());
        let owned = helios_unix::OwnedUnixBridge::new(net, stream_id, read_notify, write_notify);
        let owner = self.shared.container.shared_owner();
        Ok((
            owned,
            helios_unix::UnixCredentials {
                pid: 0,
                uid: owner.uid,
                gid: owner.gid,
            },
        ))
    }

    async fn unix_bridge_shutdown(&self, stream: u64, read: bool, write: bool) -> Result<(), u64> {
        let ep = self
            .shared
            .container
            .unix_bridges()
            .get(stream)
            .ok_or(syscall::ENOTCONN)?;
        if read {
            ep.close_read();
        }
        if write {
            ep.close_write();
        }
        Ok(())
    }

    async fn unix_bridge_readiness(&self, stream: u64) -> Result<syscall::SocketReady, u64> {
        let ep = self
            .shared
            .container
            .unix_bridges()
            .get(stream)
            .ok_or(syscall::EPIPE)?;
        let ready = ep.readiness();
        Ok(syscall::SocketReady {
            readable: ready.readable,
            writable: ready.writable,
            hangup: ready.peer_write_closed || ready.peer_read_closed,
            error: false,
        })
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, Space: UserSpace>
    syscall::UnixBridge<LinuxResources<Net, VsockImpl>>
    for LinuxThreadPlatform<CpuImpl, Net, StorageImpl, VsockImpl, Space>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    async fn unix_bridge_send(
        &self,
        stream: u64,
        data: Bytes,
        rights: Vec<
            helios_unix::PassedDescriptor<
                FsDescriptor,
                crate::UnixNetwork<Net, VsockImpl>,
                EpollUserData,
                crate::FsWatcher,
            >,
        >,
        nonblocking: bool,
    ) -> Result<usize, u64> {
        let ep = self
            .shared
            .container
            .unix_bridges()
            .get(stream)
            .ok_or(syscall::EPIPE)?;
        if rights.len() > crate::MAX_IPC_ATTACHMENTS {
            return Err(syscall::EINVAL);
        }
        let memfds = self.shared.container.memfds();
        let mut attachments = Vec::with_capacity(rights.len());
        for passed in rights {
            let helios_unix::FileDescriptor::File(open) = passed.descriptor else {
                return Err(syscall::EOPNOTSUPP);
            };
            let desc = open.node();
            if let Some(drm) = desc.drm.as_ref() {
                match drm {
                    crate::drm::DrmFd::DmaBuf(dmabuf) => {
                        let buffer = dmabuf.export_gpu_buffer().map_err(|_| syscall::EINVAL)?;
                        attachments.push(crate::IpcAttachment::GpuBuffer(buffer));
                    }
                    crate::drm::DrmFd::SyncFile(sync_file) => {
                        const ENOMEM: u64 = 12;
                        let timeline = materialize_exported_fence(
                            sync_file.prepare_export_timeline(),
                            &self.shared.spawner,
                        )
                        .map_err(|_| ENOMEM)?;
                        attachments.push(crate::IpcAttachment::Timeline(timeline));
                    }
                    crate::drm::DrmFd::SyncObj(syncobj) => {
                        attachments.push(crate::IpcAttachment::SignalSource(
                            syncobj.timeline_source(),
                        ));
                    }
                    // Raw DRM render-node fds never cross the bridge: receiving
                    // presentation buffers or fences must never grant GPU
                    // context creation or command submission authority.
                    crate::drm::DrmFd::RenderNode(_) => {
                        return Err(syscall::EOPNOTSUPP);
                    }
                }
                continue;
            }
            let Some(id) = desc.identity else {
                return Err(syscall::EOPNOTSUPP);
            };
            if !memfds.owns_identity(id) {
                return Err(syscall::EOPNOTSUPP);
            }
            let readable = desc.flags.contains(FsDescriptorFlags::READ);
            let writable = desc.flags.contains(FsDescriptorFlags::WRITE);
            let buffer = memfds
                .export_shared_buffer(id, readable, writable)
                .map_err(|_| syscall::EINVAL)?;
            attachments.push(crate::IpcAttachment::SharedBuffer(buffer));
        }
        ep.send_message_with_options(&data, attachments, nonblocking)
            .await
            .map_err(|err| match err {
                crate::IpcSendError::Closed => syscall::EPIPE,
                crate::IpcSendError::WouldBlock => syscall::EAGAIN,
                crate::IpcSendError::TooManyAttachments { .. } => syscall::EINVAL,
            })
    }

    async fn unix_bridge_recv(
        &self,
        stream: u64,
        max_bytes: usize,
        nonblocking: bool,
        peek: bool,
        accept_rights: bool,
        creds: helios_unix::UnixCredentials,
    ) -> Result<
        (
            Bytes,
            bool,
            Vec<
                helios_unix::PassedDescriptor<
                    FsDescriptor,
                    crate::UnixNetwork<Net, VsockImpl>,
                    EpollUserData,
                    crate::FsWatcher,
                >,
            >,
        ),
        u64,
    > {
        let ep = self
            .shared
            .container
            .unix_bridges()
            .get(stream)
            .ok_or(syscall::EPIPE)?;
        let message = ep
            .recv_message_with_options(max_bytes, nonblocking, peek, accept_rights)
            .await
            .map_err(|crate::IpcRecvError::WouldBlock| syscall::EAGAIN)?;
        let Some(message) = message else {
            return Ok((Bytes::new(), true, Vec::new()));
        };
        if !accept_rights || message.attachments.is_empty() {
            return Ok((message.bytes, false, Vec::new()));
        }
        let now = self.shared.clock.lock().system_time_nanos();
        let import_creds = syscall::Credentials::for_ids(creds.uid, creds.gid, Vec::new());
        let memfds = self.shared.container.memfds();
        let mut passed_rights = Vec::with_capacity(message.attachments.len());
        for attachment in message.attachments {
            match attachment {
                crate::IpcAttachment::SharedBuffer(buffer) => {
                    let (id, path, handle, flags) = memfds.import_shared_buffer(
                        &buffer,
                        "ipc-shared-buffer",
                        &import_creds,
                        now,
                    );
                    let fs_desc = FsDescriptor {
                        path,
                        kind: ComponentFsNodeKind::File,
                        flags,
                        identity: Some(id),
                        mount: None,
                        open: None,
                        drm: crate::vfs::DrmAttachment::NONE,
                        close_watch: None,
                    };
                    let open =
                        helios_unix::OpenFile::with_memfd_hold(fs_desc, handle.acquire_hold());
                    passed_rights.push(helios_unix::PassedDescriptor {
                        descriptor: helios_unix::FileDescriptor::File(open),
                        description: helios_unix::OpenDescription::new(),
                    });
                }
                crate::IpcAttachment::Timeline(timeline) => {
                    let sync_file =
                        crate::drm::DrmSyncFile::from_timeline("helios_fence", timeline);
                    let fs_desc = drm_fs_descriptor(
                        "anon_inode:sync_file",
                        crate::drm::DrmFd::SyncFile(sync_file),
                        FsDescriptorFlags::READ,
                    );
                    passed_rights.push(helios_unix::PassedDescriptor {
                        descriptor: helios_unix::FileDescriptor::File(helios_unix::OpenFile::new(
                            fs_desc,
                        )),
                        description: helios_unix::OpenDescription::new(),
                    });
                }
                crate::IpcAttachment::SignalSource(source) => {
                    let syncobj = crate::drm::DrmSyncObj::from_timeline_source(source);
                    let fs_desc = drm_fs_descriptor(
                        "anon_inode:syncobj",
                        crate::drm::DrmFd::SyncObj(syncobj),
                        FsDescriptorFlags::READ,
                    );
                    passed_rights.push(helios_unix::PassedDescriptor {
                        descriptor: helios_unix::FileDescriptor::File(helios_unix::OpenFile::new(
                            fs_desc,
                        )),
                        description: helios_unix::OpenDescription::new(),
                    });
                }
                crate::IpcAttachment::GpuBuffer(_) | crate::IpcAttachment::GpuImage(_) => {
                    // Presentation-only GPU buffers and images never cross back
                    // into Linux as mappable/submittable GEM objects.
                    tracing::debug!(
                        target: "helios_kernel::linux",
                        "dropping presentation-only GPU attachment on unix bridge recv"
                    );
                }
            }
        }
        Ok((message.bytes, false, passed_rights))
    }

    fn unix_socket_registry(&self) -> Option<&LinuxUnixSocketRegistry<Net, VsockImpl>> {
        Some(&self.shared.unix_sockets)
    }

    async fn bind_unix_socket_path(
        &self,
        cwd: &str,
        path: &str,
        umask: u32,
        creds: &syscall::Credentials,
    ) -> Result<(u64, u64), u64> {
        let now = self.shared.clock.lock().system_time_nanos();
        self.shared
            .container
            .bind_unix_socket_at(cwd, path, umask, creds, now)
            .await
    }

    async fn lookup_unix_socket_path(
        &self,
        cwd: &str,
        path: &str,
        creds: &syscall::Credentials,
    ) -> Result<(u64, u64), u64> {
        self.shared
            .container
            .lookup_unix_socket_at(cwd, path, creds)
            .await
    }
}

fn linux_errno_from_vsock_error(error: crate::VsockError) -> u64 {
    match error {
        crate::VsockError::Timeout => syscall::ETIMEDOUT,
        crate::VsockError::ConnectionRefused => syscall::ECONNREFUSED,
        crate::VsockError::ConnectionReset => syscall::ECONNRESET,
        crate::VsockError::Closed | crate::VsockError::UnknownHandle => syscall::EPIPE,
        crate::VsockError::PortInUse { .. }
        | crate::VsockError::NoEphemeralPort
        | crate::VsockError::ListenerTableFull
        | crate::VsockError::ConnectionTableFull => syscall::EADDRINUSE,
        crate::VsockError::Unavailable => syscall::ENETDOWN,
        crate::VsockError::Device(_) => 5, // EIO
    }
}

fn linux_errno_from_control_error(error: NetworkControlError) -> u64 {
    const EINVAL: u64 = 22;
    const EIO: u64 = 5;
    const EOPNOTSUPP: u64 = 95;
    match error {
        NetworkControlError::PortUnavailable => syscall::ENODEV,
        NetworkControlError::BridgeUnavailable => EOPNOTSUPP,
        NetworkControlError::InvalidBridgeRequest
        | NetworkControlError::InvalidAddress
        | NetworkControlError::InvalidRoute
        | NetworkControlError::RouteTimestampOutOfRange => EINVAL,
        NetworkControlError::BackendFault => EIO,
    }
}

use super::parse_shebang;

fn map_fs_error_to_exec(error: helios_hal::fs::FsError) -> ExecError {
    use helios_hal::fs::FsError;
    match error {
        FsError::NoEntry | FsError::Stale => ExecError::NoEntry,
        FsError::NotPermitted | FsError::Access => ExecError::Access,
        FsError::NotDirectory => ExecError::NotDir,
        FsError::IsDirectory => ExecError::IsDir,
        FsError::Loop => ExecError::Loop,
        FsError::NameTooLong => ExecError::NameTooLong,
        FsError::NoSpace | FsError::OutOfMemory => ExecError::OutOfMemory,
        _ => ExecError::Io,
    }
}

fn map_program_error_to_exec(error: &ProgramExecError) -> ExecError {
    match error.kind {
        ProgramExecErrorKind::NotFound => ExecError::NoEntry,
        ProgramExecErrorKind::PermissionDenied => ExecError::Access,
        ProgramExecErrorKind::InvalidPath => ExecError::NoEntry,
        ProgramExecErrorKind::InvalidBinary | ProgramExecErrorKind::InvalidHint => {
            ExecError::InvalidFormat
        }
        ProgramExecErrorKind::OutOfMemory => ExecError::OutOfMemory,
        _ => ExecError::Io,
    }
}

enum ExecTarget {
    Path { base_dir: String, raw_path: String },
    Resolved(String),
}

fn map_fs_op_error_to_exec(error: syscall::FsOpError) -> ExecError {
    match error {
        syscall::FsOpError::Fs(error) => map_fs_error_to_exec(error),
        syscall::FsOpError::PermissionDenied | syscall::FsOpError::NoDevice => ExecError::Access,
        syscall::FsOpError::NoData
        | syscall::FsOpError::Range
        | syscall::FsOpError::ArgTooBig
        | syscall::FsOpError::TooManyFiles => ExecError::Io,
    }
}

fn apply_chroot_to_exec_path(root: &str, raw_path: &str) -> String {
    if root == "/" || !raw_path.starts_with('/') {
        return String::from(raw_path);
    }
    let mut rel: Vec<&str> = Vec::new();
    for seg in raw_path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = rel.pop();
            }
            part => rel.push(part),
        }
    }
    let trimmed = root.trim_end_matches('/');
    if rel.is_empty() {
        String::from(trimmed)
    } else {
        alloc::format!("{trimmed}/{}", rel.join("/"))
    }
}

fn resolve_exec_spec_base<Net: ComponentHostNetwork, VsockImpl: crate::ComponentVsockService>(
    spec: &ExecSpec,
    cwd: &Arc<spin::Mutex<String>>,
    root: &Arc<spin::Mutex<String>>,
    descriptors: &Arc<spin::Mutex<Descriptors<LinuxResources<Net, VsockImpl>>>>,
) -> Result<ExecTarget, ExecError> {
    const AT_FDCWD: i32 = -100;
    if spec.path.starts_with('/') {
        let root_dir = root.lock().clone();
        return Ok(ExecTarget::Path {
            base_dir: String::from("/"),
            raw_path: apply_chroot_to_exec_path(&root_dir, &spec.path),
        });
    }
    if spec.dirfd == AT_FDCWD {
        if spec.path.is_empty() {
            return Err(ExecError::NoEntry);
        }
        return Ok(ExecTarget::Path {
            base_dir: cwd.lock().clone(),
            raw_path: spec.path.clone(),
        });
    }
    let entry = descriptors
        .lock()
        .get_entry(spec.dirfd)
        .cloned()
        .ok_or(ExecError::BadFd)?;
    let desc = match &entry.descriptor {
        helios_unix::FileDescriptor::File(open) => open.node(),
        helios_unix::FileDescriptor::Preopen { descriptor, .. } => descriptor,
        _ => {
            return Err(if spec.path.is_empty() && spec.flags & AT_EMPTY_PATH != 0 {
                ExecError::Access
            } else {
                ExecError::NotDir
            });
        }
    };
    if spec.path.is_empty() {
        if spec.flags & AT_EMPTY_PATH == 0 {
            return Err(ExecError::NoEntry);
        }
        if desc.kind == crate::ComponentFsNodeKind::Directory {
            return Err(ExecError::Access);
        }
        return Ok(ExecTarget::Resolved(desc.path.clone()));
    }
    if desc.kind != crate::ComponentFsNodeKind::Directory {
        return Err(ExecError::NotDir);
    }
    Ok(ExecTarget::Path {
        base_dir: desc.path.clone(),
        raw_path: spec.path.clone(),
    })
}

async fn prepare_exec_in_container<CpuImpl, Net, StorageImpl, VsockImpl>(
    shared: &LinuxShared<
        CpuImpl,
        Net,
        StorageImpl,
        VsockImpl,
        <CpuImpl::Native as NativeExecution>::Space,
    >,
    cwd: &Arc<spin::Mutex<String>>,
    root: &Arc<spin::Mutex<String>>,
    descriptors: &Arc<spin::Mutex<Descriptors<LinuxResources<Net, VsockImpl>>>>,
    credentials: &Arc<spin::Mutex<syscall::Credentials>>,
    spec: ExecSpec,
) -> Result<PreparedExec<CpuImpl, Net, StorageImpl, VsockImpl>, ExecError>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    const MAX_SHEBANG_DEPTH: usize = 4;
    let current_creds = credentials.lock().clone();
    let root_dir = root.lock().clone();
    let mut target = resolve_exec_spec_base(&spec, cwd, root, descriptors)?;
    let mut argv = spec.argv;
    let envp = spec.envp;
    let mut nofollow = spec.flags & AT_SYMLINK_NOFOLLOW != 0;

    for depth in 0..=MAX_SHEBANG_DEPTH {
        let fs = shared.current_filesystem();
        let (resolved, trailing_slash) = match &target {
            ExecTarget::Resolved(path) => (fs.resolve(path).map_err(map_fs_error_to_exec)?, false),
            ExecTarget::Path { base_dir, raw_path } => Box::pin(fs.walk_path_for_caller(
                base_dir,
                raw_path,
                !nofollow,
                &current_creds,
                Some(shared.caller_for_path(base_dir, raw_path, shared.pid)),
            ))
            .await
            .map_err(map_fs_op_error_to_exec)?,
        };
        let meta = resolved
            .fs()
            .stat(resolved.fs_path())
            .await
            .map_err(map_fs_error_to_exec)?;
        if meta.kind == NodeKind::Symlink {
            return Err(ExecError::Loop);
        }
        nofollow = false;
        if meta.kind == NodeKind::Directory {
            return Err(ExecError::Access);
        }
        if trailing_slash {
            return Err(ExecError::NotDir);
        }
        if meta.kind != NodeKind::File {
            return Err(ExecError::Access);
        }
        let current_path = resolved.container_path().to_owned();

        let (file_desc, file_size, head) = resolved
            .check_exec_and_open(&current_creds)
            .await
            .map_err(map_fs_op_error_to_exec)?;

        if let Some((interp, opt_arg)) = parse_shebang(&head) {
            if depth == MAX_SHEBANG_DEPTH {
                return Err(ExecError::Loop);
            }
            let mut next_argv = Vec::with_capacity(argv.len() + 2);
            next_argv.push(interp.clone());
            if let Some(arg) = opt_arg {
                next_argv.push(arg);
            }
            next_argv.push(current_path);
            if argv.len() > 1 {
                next_argv.extend(argv.into_iter().skip(1));
            }
            argv = next_argv;
            target = ExecTarget::Path {
                base_dir: cwd.lock().clone(),
                raw_path: apply_chroot_to_exec_path(&root_dir, &interp),
            };
            continue;
        }

        if is_linux_elf(&head) {
            let native = shared
                .cpu
                .native()
                .map_err(|reason| map_program_error_to_exec(&native_unavailable(reason)))?;
            let abi = Abi::for_instruction_set(native.instruction_set())
                .ok_or(ExecError::InvalidFormat)?;
            let limit = user_end(native);
            let main_headers =
                parse_elf_file_headers(&fs, &file_desc, file_size, &head, abi, limit, false)
                    .await
                    .map_err(|error| map_program_error_to_exec(&error))?;
            let interpreter = if let Some(interp_path) = main_headers.interpreter() {
                let interp_base_dir = cwd.lock().clone();
                let chroot_interp = apply_chroot_to_exec_path(&root_dir, interp_path);
                let (interp_file, interp_size, interp_head) =
                    Box::pin(open_interpreter_in_container(
                        &fs,
                        &interp_base_dir,
                        &chroot_interp,
                        &current_creds,
                    ))
                    .await
                    .map_err(map_fs_op_error_to_exec)?;
                let interp_headers = parse_elf_file_headers(
                    &fs,
                    &interp_file,
                    interp_size,
                    &interp_head,
                    abi,
                    limit,
                    true,
                )
                .await
                .map_err(|error| map_program_error_to_exec(&error))?;
                Some(ElfSource::File {
                    headers: interp_headers,
                    file: interp_file,
                    file_size: interp_size,
                })
            } else {
                None
            };
            let execfn = if spec.path.is_empty() {
                current_path.clone()
            } else {
                spec.path.clone()
            };
            let executable = LinuxExecutable {
                image: ElfSource::File {
                    headers: main_headers,
                    file: file_desc,
                    file_size,
                },
                interpreter,
                path: Some(execfn),
                abi,
                secure: false,
            };
            // Compute post-execve credentials strictly for the final binary
            // (never an intermediate `#!` script, `fs/binfmt_script.c`),
            // respecting `NO_SUID`, `PR_SET_NO_NEW_PRIVS`, and the
            // container's `ProcessAuthority` capability ceiling.
            let next_creds = resolved
                .exec_credentials(&current_creds, shared.container.authority_cap_ceiling())
                .await
                .map_err(map_fs_op_error_to_exec)?;
            let secure = syscall::permissions::exec_is_secure(&current_creds, &next_creds);
            let exe_path = current_path.clone();
            if argv.is_empty() {
                argv.push(current_path);
            }
            return Ok(PreparedExec::Linux {
                executable: Box::new(executable),
                exe_path,
                argv,
                env: envp,
                credentials: next_creds,
                secure,
            });
        }

        let contents = resolved
            .check_exec_and_read(&current_creds)
            .await
            .map_err(map_fs_op_error_to_exec)?;
        let source = ProgramSource::from_file(contents);
        match source {
            ProgramSource::LinuxElf(_) => return Err(ExecError::InvalidFormat),
            other => {
                if shared.exec_runtime.wasm.is_none() {
                    return Err(ExecError::InvalidFormat);
                }
                let Some(program_service) = shared.runtime_state.program_service() else {
                    return Err(ExecError::InvalidFormat);
                };
                let exec_auth = shared
                    .container
                    .authority()
                    .derive_exec_authority()
                    .map_err(|_| ExecError::Access)?;
                let compile = CompileAuthority::from(&exec_auth);
                let program_argv = ProgramArgv::from_caller(&current_path, argv);
                let timeline = phases::Timeline::disabled();
                let executable = program_service
                    .load_executable(
                        &compile,
                        &shared.exec_runtime.exec_context,
                        program_argv.program_name(),
                        other,
                        None,
                        &timeline,
                    )
                    .await
                    .map_err(|error| map_program_error_to_exec(&error))?;
                if matches!(executable, ProgramExecutable::Component(_)) {
                    let surviving = Preview1DescriptorTable::from_slots(descriptors.lock().clone())
                        .clone_for_exec();
                    DescriptorOrigin::SameProcess(surviving)
                        .resolve_component_output_mode(shared.output_mode.clone())
                        .map_err(|error| map_program_error_to_exec(&error))?;
                }
                let parsed_env: Vec<(String, String)> = envp
                    .into_iter()
                    .filter_map(|entry| {
                        entry
                            .split_once('=')
                            .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    })
                    .collect();
                return Ok(PreparedExec::Wasm {
                    executable,
                    argv: program_argv,
                    env: parsed_env,
                });
            }
        }
    }
    Err(ExecError::Loop)
}

/// Calling thread's context view for `arch_prctl`, `clone` / `clone3`, `fork`,
/// `vfork`, `execve`, and `execveat`.
struct ContextThread<'a, CpuImpl, Net, StorageImpl, VsockImpl, Context: UserContext>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    context: &'a mut Context,
    shared: &'a Arc<LinuxShared<CpuImpl, Net, StorageImpl, VsockImpl, Context::Space>>,
    cwd: Arc<spin::Mutex<String>>,
    root: Arc<spin::Mutex<String>>,
    descriptors: Arc<spin::Mutex<Descriptors<LinuxResources<Net, VsockImpl>>>>,
    credentials: Arc<spin::Mutex<syscall::Credentials>>,
    prepared_exec: &'a mut Option<Box<PreparedExec<CpuImpl, Net, StorageImpl, VsockImpl>>>,
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> Thread<LinuxResources<Net, VsockImpl>>
    for ContextThread<
        '_,
        CpuImpl,
        Net,
        StorageImpl,
        VsockImpl,
        <CpuImpl::Native as NativeExecution>::Context,
    >
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn thread_pointer(&self) -> u64 {
        self.context.thread_pointer().raw() as u64
    }

    fn set_thread_pointer(&mut self, address: u64) -> Result<(), Denied> {
        self.context
            .set_thread_pointer(VirtAddr::new(address as usize))
            .map_err(|_| Denied)
    }

    fn stack_pointer(&self) -> u64 {
        self.context
            .register(self.shared.abi.stack_pointer_register())
            .expect("the ABI names registers of this instruction set")
    }

    fn program_counter(&self) -> u64 {
        self.context
            .register(self.shared.abi.program_counter_register())
            .expect("the ABI names registers of this instruction set")
    }

    fn spawn_thread(
        &mut self,
        child: Process<LinuxResources<Net, VsockImpl>>,
        state: SpawnedThread,
    ) -> Result<(), SpawnError> {
        let mut child_context = self
            .context
            .try_clone()
            .map_err(|_| SpawnError::OutOfMemory)?;
        if let Some(tls) = state.tls {
            child_context
                .set_thread_pointer(VirtAddr::new(tls as usize))
                .map_err(|_| SpawnError::InvalidTls)?;
        }
        if let Some(stack) = state.stack {
            child_context
                .set_register(self.shared.abi.stack_pointer_register(), stack)
                .expect("the ABI names registers of this instruction set");
        }
        child_context
            .set_register(self.shared.registers.result, 0)
            .expect("the ABI names registers of this instruction set");
        let child_tid = child.tid().get();
        let comm = process_comm_from_exe(&self.shared.exe_path);
        let mut thread_entries = Vec::with_capacity(self.shared.proc_entries.len());
        for (reg, pid_in_ns, _) in &self.shared.proc_entries {
            reg.register_thread(
                *pid_in_ns,
                crate::ProcThreadRecord {
                    tid: child_tid,
                    comm: comm.clone(),
                    state: 'R',
                    utime_ticks: 0,
                    stime_ticks: 0,
                },
            );
            thread_entries.push((reg.clone(), *pid_in_ns));
        }
        let thread_proc_guard = ProcThreadGuard {
            entries: thread_entries,
            tid: child_tid,
        };
        let child_platform = LinuxThreadPlatform::new(self.shared.clone(), child.tid());
        let shared = self.shared.clone();
        let spawner = shared.spawner.clone();
        shared.running_tasks.fetch_add(1, Ordering::SeqCst);
        let guard = TaskDrainGuard(shared.clone());
        spawner
            .try_spawn_detached(async move {
                let _thread_proc_guard = thread_proc_guard;
                if let ThreadRunEnd::Exec(prepared, exec_proc) =
                    drive_linux_thread_boxed(child_context, child, child_platform).await
                {
                    let observer = exec_proc.observer();
                    let mut slot = shared.exec_handoff.lock();
                    if slot.is_none() {
                        *slot = Some((prepared, exec_proc));
                        drop(slot);
                        observer.terminate_group(helios_unix::ChildTermination::Exited(0));
                    }
                }
                drop(guard);
            })
            .map_err(|error| {
                tracing::warn!(
                    target: "helios_kernel::linux",
                    instance = ?self.shared.launched_instance.id(),
                    %error,
                    "refused a Linux thread: the executor's instance share is full"
                );
                SpawnError::Busy
            })
    }

    async fn spawn_process(
        &mut self,
        spawned: SpawnedProcess<LinuxResources<Net, VsockImpl>>,
    ) -> Result<(), SpawnError> {
        let mut child_context = self
            .context
            .try_clone()
            .map_err(|_| SpawnError::OutOfMemory)?;
        if let Some(tls) = spawned.tls {
            child_context
                .set_thread_pointer(VirtAddr::new(tls as usize))
                .map_err(|_| SpawnError::InvalidTls)?;
        }
        if let Some(stack) = spawned.stack {
            child_context
                .set_register(self.shared.abi.stack_pointer_register(), stack)
                .expect("the ABI names registers of this instruction set");
        }
        child_context
            .set_register(self.shared.registers.result, 0)
            .expect("the ABI names registers of this instruction set");

        let child_space = if spawned.share_vm {
            self.shared.space.clone()
        } else {
            loop {
                while let Some(page) = self.shared.space.first_swapped_page() {
                    let Some(swap) = self.shared.swap_registration.swap_handle() else {
                        return Err(SpawnError::OutOfMemory);
                    };
                    swap.fault_in_native(self.shared.swap_registration.space_id(), page)
                        .await
                        .map_err(|_| SpawnError::OutOfMemory)?;
                }
                match self.shared.space.clone_cow() {
                    Ok(space) => break Arc::new(space),
                    Err(NativeError::Swapped) => continue,
                    Err(_) => return Err(SpawnError::OutOfMemory),
                }
            }
        };
        if let Some(addr) = spawned.child_tid_addr {
            let pid_val = spawned.child.pid().get();
            loop {
                let res = if addr & 3 == 0 {
                    child_space.atomic_store_u32(VirtAddr::new(addr as usize), pid_val)
                } else {
                    child_space.write(VirtAddr::new(addr as usize), &pid_val.to_le_bytes())
                };
                match res {
                    Ok(()) => break,
                    Err(NativeError::Swapped) if spawned.share_vm => {
                        let Some(swap) = self.shared.swap_registration.swap_handle() else {
                            break;
                        };
                        let page = VirtAddr::new(addr as usize).page_floor();
                        if swap
                            .fault_in_native(self.shared.swap_registration.space_id(), page)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }

        let exec_context = &self.shared.exec_runtime.exec_context;
        let started_at = exec_context
            .runtime_state
            .uptime_nanos(exec_context.cpu.now().ticks());
        let child_name = alloc::format!("linux-pid-{}", spawned.child.pid().get());
        let child_instance = exec_context.instance_registry.register_child(
            Some(self.shared.launched_instance.id()),
            child_name,
            started_at,
        );
        let child_spawner = exec_context
            .spawner
            .instance_spawner(crate::TaskFunding::Instance, &child_instance);
        let child_shared_mem = if spawned.share_vm {
            self.shared.shared_mem.clone()
        } else {
            Arc::new(spin::Mutex::new(self.shared.shared_mem.lock().clone()))
        };
        let mut child_maps = self.shared.maps.lock().clone();
        if !spawned.share_vm && !spawned.dontfork_ranges.is_empty() {
            let mut shared_mem_guard = child_shared_mem.lock();
            for &(start, end) in &spawned.dontfork_ranges {
                if start < end {
                    let _ = child_space.unmap(page_range(start, end - start));
                    shared_mem_guard.remove_vma_range(start, end);
                    remove_proc_map_range(&mut child_maps, start, end);
                }
            }
        }
        let child_swap_registration = if spawned.share_vm {
            self.shared.swap_registration.clone()
        } else {
            Arc::new(
                self.shared.exec_runtime.native_spaces.register(
                    child_space.clone(),
                    crate::MemoryOwner::new(child_instance.id().raw()),
                    self.shared
                        .runtime_state
                        .uptime_nanos(self.shared.cpu.now().ticks()),
                ),
            )
        };
        let child_signal_state = WasixSignalState::new();
        let child_ns_set = self.shared.namespaces.derive_for_clone(
            spawned.clone_ns_flags,
            spawned.child.user_ns(),
            spawned.child.pid_namespace().clone(),
        );
        let child_pid_chain = spawned.child.pid_chain().to_vec();
        let child_uts_handle = child_ns_set.uts().state_handle().clone();
        let child_proc_mounts = child_ns_set.mnt().filesystem().proc_mount_entries();
        let mut child_proc_entries = Vec::with_capacity(child_pid_chain.len());
        for (ns, pid_in_ns) in &child_pid_chain {
            let ppid_in_ns = self
                .shared
                .pid_chain
                .iter()
                .find(|(pns, _)| pns.id() == ns.id())
                .map_or(0, |(_, ppid)| ppid.get());
            let reg = child_ns_set.registry().get_or_create_proc_registry(
                ns,
                &child_uts_handle,
                child_proc_mounts.clone(),
            );
            child_proc_entries.push((reg, pid_in_ns.get(), ppid_in_ns));
        }
        let child_ppid = if spawned.entered_new_pid_ns {
            0
        } else {
            self.shared.pid.get()
        };
        let child_shared = Arc::new(LinuxShared {
            cpu: self.shared.cpu.clone(),
            timer: self.shared.timer.clone(),
            spawner: child_spawner.clone(),
            runtime_state: self.shared.runtime_state.clone(),
            exec_runtime: self.shared.exec_runtime.clone(),
            read_serial: self.shared.read_serial,
            write_serial: self.shared.write_serial,
            output_mode: self.shared.output_mode.clone(),
            launched_instance: child_instance,
            signal_state: child_signal_state,
            container: self.shared.container.clone(),
            namespaces: child_ns_set,
            user_ns_handle: spawned.child.user_ns_handle(),
            pid_chain: child_pid_chain,
            proc_entries: child_proc_entries,
            unix_sockets: self.shared.unix_sockets.clone(),
            grants: LinuxGrants::derive(self.shared.container.authority()),
            pid: spawned.child.pid(),
            ppid: child_ppid,
            exe_path: self.shared.exe_path.clone(),
            argv: self.shared.argv.clone(),
            env: self.shared.env.clone(),
            auxv: self.shared.auxv.clone(),
            cwd_handle: spawned.child.cwd_handle(),
            descriptors_handle: spawned.child.descriptors_handle(),
            credentials_handle: spawned.child.credentials_handle(),
            maps_source: spawned.child.maps_source(),
            proc_signals: spawned.child.process_signals(),
            tty: spin::Mutex::new(self.shared.tty.lock().clone()),
            serial_peek: spin::Mutex::new(Vec::new()),
            clock: spin::Mutex::new(crate::KernelClock::new(
                self.shared.cpu.clone(),
                self.shared.runtime_state.clone(),
            )),
            abi: self.shared.abi,
            registers: self.shared.registers,
            user: self.shared.user,
            stack_top: self.shared.stack_top,
            stack_base: self.shared.stack_base,
            image_end: self.shared.image_end,
            sigreturn_trampoline: self.shared.sigreturn_trampoline,
            maps: spin::Mutex::new(child_maps),
            space: child_space,
            swap_registration: child_swap_registration,
            shared_mem: child_shared_mem,
            process_cpu_ticks: AtomicU64::new(0),
            process_sys_ticks: AtomicU64::new(0),
            peak_rss_kib: AtomicU64::new(0),
            syslog_cursor: spin::Mutex::new(0),
            syslog_clear_after: AtomicU64::new(0),
            fatal_error: spin::Mutex::new(None),
            exec_handoff: spin::Mutex::new(None),
            running_tasks: AtomicUsize::new(0),
            tasks_drained: helios_sync::Notify::new(),
        });

        spawn_forked_child_task(
            child_spawner,
            self.shared.container.clone(),
            self.shared.launched_instance.id(),
            child_context,
            spawned.child,
            child_shared,
        )
    }

    async fn prepare_exec(&mut self, spec: ExecSpec) -> Result<(), ExecError> {
        let prepared = prepare_exec_in_container_boxed(
            self.shared,
            &self.cwd,
            &self.root,
            &self.descriptors,
            &self.credentials,
            spec,
        )
        .await?;
        *self.prepared_exec = Some(Box::new(prepared));
        Ok(())
    }
}

type NativeLinuxShared<CpuImpl, Net, StorageImpl, VsockImpl> = Arc<
    LinuxShared<
        CpuImpl,
        Net,
        StorageImpl,
        VsockImpl,
        <<CpuImpl as Cpu>::Native as NativeExecution>::Space,
    >,
>;

/// Spawns the forked child's root lifecycle task outside `async fn spawn_process`
/// so rustc does not form an RPITIT type cycle through `drive_linux_process_lifecycle_boxed`.
fn spawn_forked_child_task<CpuImpl, Net, StorageImpl, VsockImpl>(
    child_spawner: crate::InstanceSpawner<CpuImpl>,
    _container: Arc<crate::LinuxContainer<StorageImpl>>,
    parent_instance_id: crate::InstanceId,
    child_context: <CpuImpl::Native as NativeExecution>::Context,
    child_proc: Process<LinuxResources<Net, VsockImpl>>,
    child_shared: NativeLinuxShared<CpuImpl, Net, StorageImpl, VsockImpl>,
) -> Result<(), SpawnError>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let child_pid = child_proc.pid();
    let child_pid_ns = child_proc.pid_namespace().clone();
    child_spawner
        .try_spawn_detached(async move {
            let mut guard = ChildExitSafetyGuard {
                pids: child_pid_ns.clone(),
                pid: child_pid,
                completed: false,
            };
            let outcome = drive_linux_process_lifecycle_boxed(
                child_context,
                child_proc,
                child_shared,
                None,
                phases::Timeline::disabled(),
            )
            .await;
            let termination = match outcome {
                Ok(exit) => exit.termination,
                Err(_) => helios_unix::ChildTermination::Killed,
            };
            guard.completed = true;
            child_pid_ns.mark_exited(child_pid, termination);
        })
        .map_err(|error| {
            tracing::warn!(
                target: "helios_kernel::linux",
                instance = ?parent_instance_id,
                %error,
                "refused a forked Linux child: the executor's instance share is full"
            );
            SpawnError::Busy
        })
}

type PreparedExecResult<CpuImpl, Net, StorageImpl, VsockImpl> =
    Result<PreparedExec<CpuImpl, Net, StorageImpl, VsockImpl>, ExecError>;

#[inline(never)]
fn prepare_exec_in_container_boxed<'a, CpuImpl, Net, StorageImpl, VsockImpl>(
    shared: &'a LinuxShared<
        CpuImpl,
        Net,
        StorageImpl,
        VsockImpl,
        <CpuImpl::Native as NativeExecution>::Space,
    >,
    cwd: &'a Arc<spin::Mutex<String>>,
    root: &'a Arc<spin::Mutex<String>>,
    descriptors: &'a Arc<spin::Mutex<syscall::Descriptors<LinuxResources<Net, VsockImpl>>>>,
    credentials: &'a Arc<spin::Mutex<syscall::Credentials>>,
    spec: ExecSpec,
) -> core::pin::Pin<
    Box<
        impl core::future::Future<Output = PreparedExecResult<CpuImpl, Net, StorageImpl, VsockImpl>>
        + use<'a, CpuImpl, Net, StorageImpl, VsockImpl>,
    >,
>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    Box::pin(prepare_exec_in_container(
        shared,
        cwd,
        root,
        descriptors,
        credentials,
        spec,
    ))
}

/// Safety net ensuring a forked child process transitions to exited state even
/// if its executor task is cancelled before normal completion.
struct ChildExitSafetyGuard {
    pids: syscall::PidNamespace,
    pid: NonZeroU32,
    completed: bool,
}

impl Drop for ChildExitSafetyGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.pids
                .mark_exited(self.pid, helios_unix::ChildTermination::Killed);
        }
    }
}

/// What ended a thread's execution loop.
enum ThreadRunEnd<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    Exited,
    Exec(
        Box<PreparedExec<CpuImpl, Net, StorageImpl, VsockImpl>>,
        Process<LinuxResources<Net, VsockImpl>>,
    ),
}

/// What ended a system call a thread was suspended in.
enum CallEnd {
    Done(ControlFlow<Exit, SyscallOutcome>),
    /// Thread-group exit or instance kill arrived; the loop's next check acts
    /// on it.
    Stopped,
}

fn forward_external_signals(process_signals: &ProcessSignals, external_signals: &WasixSignalState) {
    while let Some(signal) = external_signals.take_pending() {
        process_signals.raise_external(signal);
    }
}

fn check_thread_stop<CpuImpl, Net, StorageImpl, VsockImpl, Space>(
    process: &mut Process<LinuxResources<Net, VsockImpl>>,
    shared: &LinuxShared<CpuImpl, Net, StorageImpl, VsockImpl, Space>,
) -> bool
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    if let Some(reason) = shared.launched_instance.pending_kill() {
        match reason {
            crate::KillReason::Operator | crate::KillReason::RequesterGone => {
                process.terminate_group(helios_unix::ChildTermination::Killed);
            }
            crate::KillReason::OutOfMemory
            | crate::KillReason::SupervisorRestart
            | crate::KillReason::StoreFailed => {
                shared.record_fatal(map_program_runtime_error(wasmtime::Error::from(
                    crate::InstanceKilled { reason },
                )));
                process.terminate_group(helios_unix::ChildTermination::Killed);
            }
        }
        return true;
    }
    if process.group_ended() {
        return true;
    }
    forward_external_signals(&process.process_signals(), &shared.signal_state);
    false
}

/// Parks the thread while its process is stopped (`SIGSTOP`/`SIGTSTP`/etc.)
/// until `SIGCONT`, `SIGKILL`, group termination, or an instance kill arrives.
async fn wait_while_stopped<CpuImpl, Net, StorageImpl, VsockImpl, Space>(
    process: &mut Process<LinuxResources<Net, VsockImpl>>,
    shared: &LinuxShared<CpuImpl, Net, StorageImpl, VsockImpl, Space>,
    observer: &syscall::ProcessObserver,
) -> bool
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let proc_signals = process.process_signals();
    loop {
        if check_thread_stop(process, shared) {
            return true;
        }
        let mut stop_wait = proc_signals.stop_waiter();
        let mut group_wait = observer.waiter();
        let mut signal_wait = shared.signal_state.wait_state();
        let mut kill_wait = shared.launched_instance.arm_kill_wait();
        forward_external_signals(&proc_signals, &shared.signal_state);
        if !proc_signals.is_stopped() {
            return false;
        }
        if check_thread_stop(process, shared) {
            return true;
        }
        core::future::poll_fn(|cx| {
            let resumed = proc_signals
                .poll_stop_changed(cx, &mut stop_wait)
                .is_ready();
            let group_stopped = observer.poll_changed(cx, &mut group_wait).is_ready();
            let signalled = shared
                .signal_state
                .poll_changed(cx, &mut signal_wait)
                .is_ready();
            let killed = shared
                .launched_instance
                .poll_kill_wait(cx, &mut kill_wait)
                .is_ready();
            if resumed || group_stopped || signalled || killed {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}

/// Applies signal delivery on return to user mode. Returns `true` when the
/// thread group was terminated and the driving loop should exit.
async fn deliver_and_apply<CpuImpl, Net, StorageImpl, VsockImpl, Context>(
    process: &mut Process<LinuxResources<Net, VsockImpl>>,
    context: &mut Context,
    shared: &LinuxShared<CpuImpl, Net, StorageImpl, VsockImpl, Context::Space>,
    restart: Option<SyscallRestart>,
) -> bool
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
    Context: UserContext,
{
    let mut memory = shared.linux_memory(Some(
        shared.stack_growth(process.limit(Resource::Stack).current),
    ));
    match process
        .deliver_pending_signals(context, &mut memory, restart, shared.sigreturn_trampoline)
        .await
    {
        SignalDelivery::None | SignalDelivery::Delivered => false,
        SignalDelivery::Stopped(signal) => {
            process.mark_stopped(signal);
            false
        }
        SignalDelivery::Terminated { signal, .. } => {
            // No core dump file is produced (`RLIMIT_CORE` default is 0), so
            // `WCOREDUMP` stays false as on Linux.
            process.terminate_group(helios_unix::ChildTermination::Signaled(
                helios_unix::SignalTermination {
                    signal: signal.raw(),
                    core_dumped: false,
                },
            ));
            true
        }
    }
}

/// Delivers an unresolvable hardware fault as a Linux signal (`force_sig_fault`
/// semantics). Returns `true` when the thread group terminated.
async fn handle_unresolvable_fault<CpuImpl, Net, StorageImpl, VsockImpl, Context>(
    process: &mut Process<LinuxResources<Net, VsockImpl>>,
    context: &mut Context,
    shared: &LinuxShared<CpuImpl, Net, StorageImpl, VsockImpl, Context::Space>,
    instance_id: crate::InstanceId,
    mut fault: UserFault,
) -> bool
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
    Context: UserContext,
{
    // Linux decides `SEGV_MAPERR` vs `SEGV_ACCERR` from VMA presence rather
    // than hardware PTE residency: a first write to a lazy-committed `PROT_READ`
    // or `PROT_NONE` mapping faults with `present == false` in hardware yet
    // delivers `SEGV_ACCERR` because the mapping exists.
    if let FaultKind::Page {
        address,
        present: ref mut present @ false,
        ..
    } = fault.kind
        && shared.user.contains(address)
        && shared
            .space
            .mapping(VirtRange::new(address.page_floor(), PhysFrame::SIZE))
            .is_some()
    {
        *present = true;
    }
    let mut memory = shared.linux_memory(Some(
        shared.stack_growth(process.limit(Resource::Stack).current),
    ));
    match process
        .deliver_fault_signal(fault, context, &mut memory, shared.sigreturn_trampoline)
        .await
    {
        SignalDelivery::Delivered => false,
        SignalDelivery::Terminated { signal, .. } => {
            tracing::debug!(
                target: "helios_kernel::linux",
                instance = ?instance_id,
                tid = process.tid().get(),
                ?fault,
                signal = signal.raw(),
                "Linux thread faulted"
            );
            process.terminate_group(helios_unix::ChildTermination::Signaled(
                helios_unix::SignalTermination {
                    signal: signal.raw(),
                    core_dumped: false,
                },
            ));
            true
        }
        SignalDelivery::None | SignalDelivery::Stopped(_) => false,
    }
}

/// Delivers `SIGBUS` (`BUS_ADRERR`) for an access beyond the backing file's end.
/// Returns `true` when the thread group terminated.
async fn handle_bus_fault<CpuImpl, Net, StorageImpl, VsockImpl, Context>(
    process: &mut Process<LinuxResources<Net, VsockImpl>>,
    context: &mut Context,
    shared: &LinuxShared<CpuImpl, Net, StorageImpl, VsockImpl, Context::Space>,
    instance_id: crate::InstanceId,
    address: VirtAddr,
) -> bool
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
    Context: UserContext,
{
    let mut memory = shared.linux_memory(Some(
        shared.stack_growth(process.limit(Resource::Stack).current),
    ));
    match process
        .deliver_bus_fault(
            address.raw() as u64,
            context,
            &mut memory,
            shared.sigreturn_trampoline,
        )
        .await
    {
        SignalDelivery::Delivered => false,
        SignalDelivery::Terminated { signal, .. } => {
            tracing::debug!(
                target: "helios_kernel::linux",
                instance = ?instance_id,
                tid = process.tid().get(),
                ?address,
                signal = signal.raw(),
                "Linux thread received SIGBUS"
            );
            process.terminate_group(helios_unix::ChildTermination::Signaled(
                helios_unix::SignalTermination {
                    signal: signal.raw(),
                    core_dumped: false,
                },
            ));
            true
        }
        SignalDelivery::None | SignalDelivery::Stopped(_) => false,
    }
}

/// Delivers `SIGSYS` (`SYS_SECCOMP`) for `SECCOMP_RET_TRAP` without
/// overwriting the original syscall registers. Returns `true` when the thread
/// group terminated.
async fn handle_seccomp_trap<CpuImpl, Net, StorageImpl, VsockImpl, Context>(
    process: &mut Process<LinuxResources<Net, VsockImpl>>,
    context: &mut Context,
    shared: &LinuxShared<CpuImpl, Net, StorageImpl, VsockImpl, Context::Space>,
    instance_id: crate::InstanceId,
    trap: syscall::SeccompTrap,
) -> bool
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
    Context: UserContext,
{
    let mut memory = shared.linux_memory(Some(
        shared.stack_growth(process.limit(Resource::Stack).current),
    ));
    match process
        .deliver_seccomp_trap(trap, context, &mut memory, shared.sigreturn_trampoline)
        .await
    {
        SignalDelivery::Delivered => false,
        SignalDelivery::Terminated { signal, .. } => {
            tracing::debug!(
                target: "helios_kernel::linux",
                instance = ?instance_id,
                tid = process.tid().get(),
                syscall = trap.syscall,
                arch = trap.arch,
                data = trap.data,
                signal = signal.raw(),
                "Linux thread terminated by seccomp SIGSYS"
            );
            process.terminate_group(helios_unix::ChildTermination::Signaled(
                helios_unix::SignalTermination {
                    signal: signal.raw(),
                    core_dumped: false,
                },
            ));
            true
        }
        SignalDelivery::None | SignalDelivery::Stopped(_) => false,
    }
}

/// Resolves one demand-paged backing fault (`page_va`) inside `space` using
/// `container`'s filesystem, [`crate::FilePageCache`], and `shared_mem`.
///
/// Shared between hardware page faults (`handle_backing_fault`) and kernel
/// syscall memory copies (`ContainerBacking::resolve_page`) so both follow the
/// exact same EOF (`SIGBUS`), clean page-cache sharing, private COW, and
/// `MAP_SHARED` coherence rules.
#[expect(
    clippy::too_many_arguments,
    reason = "backing fault resolution requires address space, shared_mem, container, current mount-ns filesystem, dns_servers, vma, page_va, and write flag"
)]
async fn resolve_backing_page_in_container<Space: UserSpace, StorageImpl: crate::Storage>(
    space: &Space,
    shared_mem: &spin::Mutex<SharedMemoryTable>,
    container: &crate::LinuxContainer<StorageImpl>,
    filesystem: &crate::ContainerFilesystem<StorageImpl>,
    dns_servers: &[crate::NetworkIpAddress],
    vma: syscall::VmaBacking<FsDescriptor>,
    page_va: VirtAddr,
    for_write: bool,
) -> Result<(), BackingFaultError> {
    let page_size = PhysFrame::SIZE as u64;
    match vma {
        syscall::VmaBacking::SharedAnon {
            start,
            object_id,
            object_offset,
        } => {
            let Some(obj) = shared_mem.lock().get_object(object_id) else {
                return Err(BackingFaultError::NotMapped);
            };
            let page_idx = object_offset.saturating_add(page_va.raw() as u64 - start) / page_size;
            let frame = obj.get_or_alloc_frame(page_idx).map_err(|err| match err {
                NativeError::OutOfMemory => BackingFaultError::OutOfMemory,
                other => panic!("allocating shared anonymous frame at {page_va:?}: {other}"),
            })?;
            match space.attach_shared_frame(page_va, frame) {
                Ok(()) => Ok(()),
                Err(NativeError::OutOfMemory) => Err(BackingFaultError::OutOfMemory),
                Err(NativeError::NotMapped) => Err(BackingFaultError::NotMapped),
                Err(error) => panic!("attaching shared anonymous frame at {page_va:?}: {error}"),
            }
        }
        syscall::VmaBacking::File(vma) => {
            let page_file_off = vma
                .file_offset
                .saturating_add(page_va.raw() as u64 - vma.start);
            let is_memfd = vma
                .file
                .identity
                .is_some_and(|id| container.memfds().owns_identity(id));
            let file_size = if is_memfd {
                let id = vma.file.identity.expect("checked memfd identity");
                container
                    .memfds()
                    .stat(id)
                    .map(|s| s.size)
                    .map_err(|_| BackingFaultError::Bus)?
            } else {
                match filesystem.stat_descriptor(&vma.file).await {
                    Ok(info) => info.metadata.size,
                    Err(syscall::FsOpError::Fs(FsError::NoEntry)) => container
                        .synthetic_etc_file(&vma.file.path, dns_servers)
                        .map(|bytes| bytes.len() as u64)
                        .ok_or(BackingFaultError::Bus)?,
                    Err(_) => return Err(BackingFaultError::Bus),
                }
            };
            let eof_page = file_size
                .checked_add(page_size - 1)
                .map_or(u64::MAX, |n| n & !(page_size - 1));
            if file_size == 0 || page_file_off >= eof_page {
                return Err(BackingFaultError::Bus);
            }
            let page_idx = page_file_off / page_size;

            if vma.is_shared {
                let Some(obj) = shared_mem.lock().get_object(vma.shared_object) else {
                    return Err(BackingFaultError::Bus);
                };
                if let Some(frame) = obj.get_frame(page_idx) {
                    return match space.attach_shared_frame(page_va, frame) {
                        Ok(()) => Ok(()),
                        Err(NativeError::OutOfMemory) => Err(BackingFaultError::OutOfMemory),
                        Err(NativeError::NotMapped) => Err(BackingFaultError::NotMapped),
                        Err(error) => {
                            panic!("attaching shared file frame at {page_va:?}: {error}")
                        }
                    };
                }
                // On a strictly read-only mount with `!VM_MAYWRITE`, no process
                // can write through `MAP_SHARED` or `write(2)`, so we can share
                // the immutable clean `FilePageCache` frame directly with zero
                // duplicate frame allocation.
                if !is_memfd
                    && !vma.may_write
                    && !filesystem.is_writable_path(&vma.file.path)
                    && let Ok(Some(clean)) = filesystem.read_page_cached(&vma.file, page_idx).await
                {
                    return match space.attach_cow_frame(page_va, clean) {
                        Ok(()) | Err(NativeError::Overlap) => Ok(()),
                        Err(NativeError::OutOfMemory) => Err(BackingFaultError::OutOfMemory),
                        Err(NativeError::NotMapped) => Err(BackingFaultError::NotMapped),
                        Err(error) => {
                            panic!("attaching read-only shared file frame at {page_va:?}: {error}")
                        }
                    };
                }
                let frame_res = if is_memfd {
                    obj.get_or_alloc_frame(page_idx)
                } else {
                    match filesystem.read_page_cached(&vma.file, page_idx).await {
                        Ok(Some(clean)) => obj.load_from_clean_frame(page_idx, clean),
                        Ok(None) => {
                            let bytes = read_backing_bytes_in_container(
                                container,
                                filesystem,
                                dns_servers,
                                &vma.file,
                                page_file_off,
                                PhysFrame::SIZE,
                            )
                            .await
                            .ok_or(BackingFaultError::Bus)?;
                            obj.load_file_page(page_idx, &bytes)
                        }
                        Err(crate::PageCacheError::OutOfMemory) => Err(NativeError::OutOfMemory),
                        Err(crate::PageCacheError::Io(_)) => return Err(BackingFaultError::Bus),
                    }
                };
                let frame = frame_res.map_err(|err| match err {
                    NativeError::OutOfMemory => BackingFaultError::OutOfMemory,
                    other => panic!("loading shared file frame at {page_va:?}: {other}"),
                })?;
                return match space.attach_shared_frame(page_va, frame) {
                    Ok(()) => Ok(()),
                    Err(NativeError::OutOfMemory) => Err(BackingFaultError::OutOfMemory),
                    Err(NativeError::NotMapped) => Err(BackingFaultError::NotMapped),
                    Err(error) => panic!("attaching shared file frame at {page_va:?}: {error}"),
                };
            }

            // `MAP_PRIVATE` file mapping or demand-paged ELF `PT_LOAD` / `PT_INTERP`.
            let valid_in_page = match vma.file_limit {
                Some(limit) if page_file_off >= limit => 0usize,
                Some(limit) => limit.saturating_sub(page_file_off).min(page_size) as usize,
                None => PhysFrame::SIZE,
            };
            if valid_in_page == 0 {
                let frame = crate::SharedPageObject::allocate_frame_from_bytes(&[])
                    .map_err(|_| BackingFaultError::OutOfMemory)?;
                return match space.install_private_frame(page_va, frame) {
                    Ok(()) | Err(NativeError::Overlap) => Ok(()),
                    Err(NativeError::OutOfMemory) => Err(BackingFaultError::OutOfMemory),
                    Err(NativeError::NotMapped) => Err(BackingFaultError::NotMapped),
                    Err(error) => {
                        panic!("installing zeroed private file frame at {page_va:?}: {error}")
                    }
                };
            }
            let needs_zero_tail = valid_in_page < PhysFrame::SIZE
                && file_size > page_file_off.saturating_add(valid_in_page as u64);
            let has_dirty_shared = !is_memfd
                && vma.file.identity.is_some_and(|id| {
                    container
                        .shared_files()
                        .get(id.domain().raw(), id.local())
                        .is_some_and(|obj| obj.is_page_dirty(page_idx))
                });

            if !is_memfd && !has_dirty_shared {
                match filesystem.read_page_cached(&vma.file, page_idx).await {
                    Ok(Some(clean)) => {
                        if needs_zero_tail {
                            let priv_frame =
                                crate::SharedPageObject::copy_frame_prefix(&clean, valid_in_page)
                                    .map_err(|_| BackingFaultError::OutOfMemory)?;
                            return match space.install_private_frame(page_va, priv_frame) {
                                Ok(()) | Err(NativeError::Overlap) => Ok(()),
                                Err(NativeError::OutOfMemory) => {
                                    Err(BackingFaultError::OutOfMemory)
                                }
                                Err(NativeError::NotMapped) => Err(BackingFaultError::NotMapped),
                                Err(error) => {
                                    panic!(
                                        "installing tail private file frame at {page_va:?}: {error}"
                                    )
                                }
                            };
                        }
                        if for_write {
                            let priv_frame = crate::SharedPageObject::copy_frame(&clean)
                                .map_err(|_| BackingFaultError::OutOfMemory)?;
                            return match space.install_private_frame(page_va, priv_frame) {
                                Ok(()) | Err(NativeError::Overlap) => Ok(()),
                                Err(NativeError::OutOfMemory) => {
                                    Err(BackingFaultError::OutOfMemory)
                                }
                                Err(NativeError::NotMapped) => Err(BackingFaultError::NotMapped),
                                Err(error) => {
                                    panic!(
                                        "installing writable private file frame at {page_va:?}: {error}"
                                    )
                                }
                            };
                        }
                        return match space.attach_cow_frame(page_va, clean) {
                            Ok(()) | Err(NativeError::Overlap) => Ok(()),
                            Err(NativeError::OutOfMemory) => Err(BackingFaultError::OutOfMemory),
                            Err(NativeError::NotMapped) => Err(BackingFaultError::NotMapped),
                            Err(error) => {
                                panic!("attaching cached COW file frame at {page_va:?}: {error}")
                            }
                        };
                    }
                    Ok(None) => {}
                    Err(crate::PageCacheError::OutOfMemory) => {
                        return Err(BackingFaultError::OutOfMemory);
                    }
                    Err(crate::PageCacheError::Io(_)) => return Err(BackingFaultError::Bus),
                }
            }

            // Fallback path for memfds, non-cacheable files, or pages with
            // unflushed `MAP_SHARED` dirty overlays.
            let bytes = read_backing_bytes_in_container(
                container,
                filesystem,
                dns_servers,
                &vma.file,
                page_file_off,
                valid_in_page,
            )
            .await
            .ok_or(BackingFaultError::Bus)?;
            let priv_frame = crate::SharedPageObject::allocate_frame_from_bytes(&bytes)
                .map_err(|_| BackingFaultError::OutOfMemory)?;
            match space.install_private_frame(page_va, priv_frame) {
                Ok(()) | Err(NativeError::Overlap) => Ok(()),
                Err(NativeError::OutOfMemory) => Err(BackingFaultError::OutOfMemory),
                Err(NativeError::NotMapped) => Err(BackingFaultError::NotMapped),
                Err(error) => panic!("installing private file frame at {page_va:?}: {error}"),
            }
        }
    }
}

async fn read_backing_bytes_in_container<StorageImpl: crate::Storage>(
    container: &crate::LinuxContainer<StorageImpl>,
    filesystem: &crate::ContainerFilesystem<StorageImpl>,
    dns_servers: &[crate::NetworkIpAddress],
    file: &FsDescriptor,
    offset: u64,
    max_bytes: usize,
) -> Option<Bytes> {
    if let Some(id) = file.identity
        && container.memfds().owns_identity(id)
    {
        return container.memfds().read_at(id, offset, max_bytes).ok();
    }
    match filesystem.read_descriptor_at(file, offset, max_bytes).await {
        Ok(bytes) => {
            if !bytes.is_empty()
                && let Some(id) = file.identity
                && container
                    .shared_files()
                    .get(id.domain().raw(), id.local())
                    .is_some()
            {
                let mut buf = bytes.to_vec();
                container.shared_files().overlay_file_read(
                    id.domain().raw(),
                    id.local(),
                    offset,
                    &mut buf,
                );
                return Some(Bytes::from(buf));
            }
            Some(bytes)
        }
        Err(syscall::FsOpError::Fs(FsError::NoEntry)) => {
            let bytes = container.synthetic_etc_file(&file.path, dns_servers)?;
            let start = usize::try_from(offset)
                .unwrap_or(bytes.len())
                .min(bytes.len());
            let end = start.saturating_add(max_bytes).min(bytes.len());
            Some(Bytes::copy_from_slice(&bytes[start..end]))
        }
        Err(_) => None,
    }
}

/// Resolves a demand-backing fault (`NativeError::BackingFault`) on an
/// uncommitted `MAP_SHARED` or file-backed VMA page, delivering `SIGBUS` when
/// the page lies beyond the backing file's end. Returns `true` when the thread
/// group terminated.
async fn handle_backing_fault<CpuImpl, Net, StorageImpl, VsockImpl>(
    process: &mut Process<LinuxResources<Net, VsockImpl>>,
    context: &mut <CpuImpl::Native as NativeExecution>::Context,
    shared: &LinuxShared<
        CpuImpl,
        Net,
        StorageImpl,
        VsockImpl,
        <CpuImpl::Native as NativeExecution>::Space,
    >,
    _platform: &LinuxThreadPlatform<
        CpuImpl,
        Net,
        StorageImpl,
        VsockImpl,
        <CpuImpl::Native as NativeExecution>::Space,
    >,
    instance_id: crate::InstanceId,
    fault: UserFault,
    address: VirtAddr,
) -> bool
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let page_va = address.page_floor();
    let Some(vma) = process.lookup_vma(address.raw() as u64) else {
        return handle_unresolvable_fault(process, context, shared, instance_id, fault).await;
    };
    let for_write = matches!(
        fault.kind,
        FaultKind::Page { access, .. } if access.contains(PageFlags::WRITE)
    );
    let dns_servers = shared
        .runtime_state
        .network_service()
        .map(|service| service.dns_servers())
        .unwrap_or_default();
    let fs = shared.current_filesystem();
    match resolve_backing_page_in_container(
        &*shared.space,
        &shared.shared_mem,
        &shared.container,
        &fs,
        &dns_servers,
        vma,
        page_va,
        for_write,
    )
    .await
    {
        Ok(()) => false,
        Err(BackingFaultError::Bus) => {
            handle_bus_fault(process, context, shared, instance_id, address).await
        }
        Err(BackingFaultError::NotMapped) => {
            handle_unresolvable_fault(process, context, shared, instance_id, fault).await
        }
        Err(BackingFaultError::OutOfMemory) => {
            shared.record_fatal(native_error(NativeError::OutOfMemory));
            process.terminate_group(helios_unix::ChildTermination::Killed);
            true
        }
    }
}

#[inline(never)]
fn handle_backing_fault_boxed<'a, CpuImpl, Net, StorageImpl, VsockImpl>(
    process: &'a mut Process<LinuxResources<Net, VsockImpl>>,
    context: &'a mut <CpuImpl::Native as NativeExecution>::Context,
    shared: &'a LinuxShared<
        CpuImpl,
        Net,
        StorageImpl,
        VsockImpl,
        <CpuImpl::Native as NativeExecution>::Space,
    >,
    platform: &'a LinuxThreadPlatform<
        CpuImpl,
        Net,
        StorageImpl,
        VsockImpl,
        <CpuImpl::Native as NativeExecution>::Space,
    >,
    instance_id: crate::InstanceId,
    fault: UserFault,
    address: VirtAddr,
) -> core::pin::Pin<
    Box<
        impl core::future::Future<Output = bool> + Send + use<'a, CpuImpl, Net, StorageImpl, VsockImpl>,
    >,
>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    Box::pin(handle_backing_fault(
        process,
        context,
        shared,
        platform,
        instance_id,
        fault,
        address,
    ))
}

#[inline(never)]
fn flush_shared_mappings_boxed<'a, CpuImpl, Net, StorageImpl, VsockImpl, Resolver>(
    process: &'a Process<LinuxResources<Net, VsockImpl>>,
    memory: &'a LinuxMemory<'a, <CpuImpl::Native as NativeExecution>::Space, Resolver>,
    platform: &'a mut LinuxThreadPlatform<
        CpuImpl,
        Net,
        StorageImpl,
        VsockImpl,
        <CpuImpl::Native as NativeExecution>::Space,
    >,
) -> core::pin::Pin<
    Box<
        impl core::future::Future<Output = ()> + use<'a, CpuImpl, Net, StorageImpl, VsockImpl, Resolver>,
    >,
>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
    Resolver: BackingFaultResolver,
{
    Box::pin(process.flush_shared_mappings(memory, platform))
}

#[inline(never)]
fn drive_linux_thread_boxed<CpuImpl, Net, StorageImpl, VsockImpl>(
    context: <CpuImpl::Native as NativeExecution>::Context,
    process: Process<LinuxResources<Net, VsockImpl>>,
    platform: LinuxThreadPlatform<
        CpuImpl,
        Net,
        StorageImpl,
        VsockImpl,
        <CpuImpl::Native as NativeExecution>::Space,
    >,
) -> core::pin::Pin<
    Box<
        impl core::future::Future<Output = ThreadRunEnd<CpuImpl, Net, StorageImpl, VsockImpl>>
        + Send
        + use<CpuImpl, Net, StorageImpl, VsockImpl>,
    >,
>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    Box::pin(drive_linux_thread(context, process, platform))
}

#[inline(never)]
fn drive_linux_process_lifecycle_boxed<CpuImpl, Net, StorageImpl, VsockImpl>(
    context: <CpuImpl::Native as NativeExecution>::Context,
    process: Process<LinuxResources<Net, VsockImpl>>,
    shared: NativeLinuxShared<CpuImpl, Net, StorageImpl, VsockImpl>,
    root_guard: Option<crate::ContainerProcessGuard>,
    timeline: phases::Timeline,
) -> core::pin::Pin<
    Box<
        impl core::future::Future<Output = Result<ChildExit, ProgramExecError>>
        + use<CpuImpl, Net, StorageImpl, VsockImpl>,
    >,
>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    Box::pin(drive_linux_process_lifecycle(
        context, process, shared, root_guard, timeline,
    ))
}

/// Drives one Linux thread (`main` or a `clone`-spawned worker) until that
/// thread exits (`exit`), condemns the group (`exit_group`, unhandled fault,
/// OOM), commits an `execve`/`execveat` replacement, or observes condemnation
/// from a sibling, signal or kill.
async fn drive_linux_thread<CpuImpl, Net, StorageImpl, VsockImpl>(
    mut context: <CpuImpl::Native as NativeExecution>::Context,
    mut process: Process<LinuxResources<Net, VsockImpl>>,
    mut platform: LinuxThreadPlatform<
        CpuImpl,
        Net,
        StorageImpl,
        VsockImpl,
        <CpuImpl::Native as NativeExecution>::Space,
    >,
) -> ThreadRunEnd<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let shared = platform.shared.clone();
    let observer = process.observer();
    let proc_signals = process.process_signals();
    let instance_id = shared.launched_instance.id();
    let registers = shared.registers;
    loop {
        if check_thread_stop(&mut process, &shared) {
            break;
        }
        if process.is_stopped() && wait_while_stopped(&mut process, &shared, &observer).await {
            break;
        }
        if deliver_and_apply(&mut process, &mut context, &shared, None).await {
            break;
        }
        if process.is_stopped() {
            continue;
        }
        shared.record_activity();
        let slice_began = shared.cpu.now().ticks();
        let container_slice = shared.container.enter_slice();
        let stop = context.resume(&shared.space);
        drop(container_slice);
        let elapsed = shared.cpu.now().ticks().saturating_sub(slice_began);
        platform.thread_cpu_ticks += elapsed;
        shared
            .process_cpu_ticks
            .fetch_add(elapsed, Ordering::Relaxed);
        let user_ns = shared.cpu.timebase().ticks_to_nanos(elapsed);
        process.account_cpu_timers(user_ns, user_ns);
        match stop {
            Stop::SystemCall => {
                let (call, orig_reg) = {
                    let read = |register| {
                        context
                            .register(register)
                            .expect("the ABI names registers of this instruction set")
                    };
                    (
                        Call {
                            number: read(registers.number),
                            arguments: registers.arguments.map(read),
                        },
                        read(registers.result),
                    )
                };
                // Arm every stop source before testing them so an `exit_group`,
                // signal or kill raised during the user slice cannot be missed
                // before `dispatch` suspends.
                let mut group_wait = observer.waiter();
                let mut signal_wait = shared.signal_state.wait_state();
                let mut kill_wait = shared.launched_instance.arm_kill_wait();
                if check_thread_stop(&mut process, &shared) {
                    break;
                }
                let syscall_began = shared.cpu.now().ticks();
                let mut prepared_exec = None;
                let ended = {
                    let mut memory = shared.linux_memory(Some(
                        shared.stack_growth(process.limit(Resource::Stack).current),
                    ));
                    let mut thread = ContextThread {
                        context: &mut context,
                        shared: &shared,
                        cwd: process.cwd_handle(),
                        root: process.root_handle(),
                        descriptors: process.descriptors_handle(),
                        credentials: process.credentials_handle(),
                        prepared_exec: &mut prepared_exec,
                    };
                    let mut call = core::pin::pin!(syscall::dispatch(
                        &mut process,
                        call,
                        &mut memory,
                        &mut thread,
                        &mut platform,
                    ));
                    core::future::poll_fn(|cx| {
                        // Forward any externally raised signals into Linux's
                        // signal mailbox so blocking syscalls observe them via
                        // their own `ThreadSignalSlot` and handle masks/EINTR.
                        if shared
                            .signal_state
                            .poll_changed(cx, &mut signal_wait)
                            .is_ready()
                        {
                            forward_external_signals(&proc_signals, &shared.signal_state);
                            signal_wait = shared.signal_state.wait_state();
                            let _ = shared.signal_state.poll_changed(cx, &mut signal_wait);
                        }
                        if let Poll::Ready(flow) = call.as_mut().poll(cx) {
                            return Poll::Ready(CallEnd::Done(flow));
                        }
                        let group_stopped = observer.poll_changed(cx, &mut group_wait).is_ready();
                        let killed = shared
                            .launched_instance
                            .poll_kill_wait(cx, &mut kill_wait)
                            .is_ready();
                        if group_stopped || killed {
                            Poll::Ready(CallEnd::Stopped)
                        } else {
                            Poll::Pending
                        }
                    })
                    .await
                };
                let sys_elapsed = shared.cpu.now().ticks().saturating_sub(syscall_began);
                platform.thread_sys_ticks += sys_elapsed;
                shared
                    .process_sys_ticks
                    .fetch_add(sys_elapsed, Ordering::Relaxed);
                let sys_ns = shared.cpu.timebase().ticks_to_nanos(sys_elapsed);
                process.account_cpu_timers(0, sys_ns);
                shared.record_activity();
                match ended {
                    CallEnd::Done(ControlFlow::Continue(SyscallOutcome::Return(result))) => {
                        context
                            .set_register(registers.result, result)
                            .expect("the ABI names registers of this instruction set");
                    }
                    CallEnd::Done(ControlFlow::Continue(SyscallOutcome::RestartSys)) => {
                        if deliver_and_apply(
                            &mut process,
                            &mut context,
                            &shared,
                            Some(SyscallRestart::RestartSys { orig_reg }),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    CallEnd::Done(ControlFlow::Continue(SyscallOutcome::RestartNoHand)) => {
                        if deliver_and_apply(
                            &mut process,
                            &mut context,
                            &shared,
                            Some(SyscallRestart::RestartNoHand { orig_reg }),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    CallEnd::Done(ControlFlow::Continue(SyscallOutcome::SigReturn)) => {
                        let memory = shared.linux_memory(None);
                        if process
                            .restore_signal_frame(&mut context, &memory)
                            .await
                            .is_err()
                        {
                            process.terminate_group(helios_unix::ChildTermination::Signaled(
                                helios_unix::SignalTermination {
                                    signal: helios_unix::Signal::SIGSEGV.raw(),
                                    core_dumped: false,
                                },
                            ));
                            break;
                        }
                    }
                    CallEnd::Done(ControlFlow::Continue(SyscallOutcome::Exec)) => {
                        let memory = shared.linux_memory(None);
                        flush_shared_mappings_boxed(&process, &memory, &mut platform).await;
                        let prepared = prepared_exec
                            .expect("SyscallOutcome::Exec follows Thread::prepare_exec");
                        return ThreadRunEnd::Exec(prepared, process);
                    }
                    CallEnd::Done(ControlFlow::Continue(SyscallOutcome::SeccompTrap(trap))) => {
                        if handle_seccomp_trap(
                            &mut process,
                            &mut context,
                            &shared,
                            instance_id,
                            trap,
                        )
                        .await
                        {
                            break;
                        }
                    }
                    CallEnd::Done(ControlFlow::Break(_)) => break,
                    CallEnd::Stopped => {}
                }
            }
            Stop::Preempted | Stop::Interrupted => crate::yield_now().await,
            Stop::Fault(fault) => match fault.kind {
                // An uncommitted page's first touch, a translation older than
                // the page's current access, a swapped-out private page, or
                // growth of the initial stack: resolved atomically against
                // concurrent sibling VM ops.
                FaultKind::Page {
                    address,
                    access,
                    present,
                } if shared.user.contains(address) => {
                    match shared.space.resolve_fault(address, access) {
                        Ok(()) => {}
                        Err(NativeError::Swapped) => {
                            let page = address.page_floor();
                            let Some(swap) = shared.swap_registration.swap_handle() else {
                                if handle_bus_fault(
                                    &mut process,
                                    &mut context,
                                    &shared,
                                    instance_id,
                                    address,
                                )
                                .await
                                {
                                    break;
                                }
                                continue;
                            };
                            match swap
                                .fault_in_native(shared.swap_registration.space_id(), page)
                                .await
                            {
                                Ok(()) => match shared.space.resolve_fault(address, access) {
                                    Ok(()) | Err(NativeError::Swapped) => {}
                                    Err(NativeError::OutOfMemory) => {
                                        shared.record_fatal(native_error(NativeError::OutOfMemory));
                                        process
                                            .terminate_group(helios_unix::ChildTermination::Killed);
                                        break;
                                    }
                                    Err(NativeError::NotMapped) => {
                                        if handle_unresolvable_fault(
                                            &mut process,
                                            &mut context,
                                            &shared,
                                            instance_id,
                                            fault,
                                        )
                                        .await
                                        {
                                            break;
                                        }
                                    }
                                    Err(error) => panic!(
                                        "resolving swapped page fault at {address:?}: {error}"
                                    ),
                                },
                                Err(
                                    crate::SwapFaultError::AddressSpace
                                    | crate::SwapFaultError::OutOfFrames,
                                ) => {
                                    shared.record_fatal(native_error(NativeError::OutOfMemory));
                                    process.terminate_group(helios_unix::ChildTermination::Killed);
                                    break;
                                }
                                Err(
                                    crate::SwapFaultError::Backend
                                    | crate::SwapFaultError::NotConfigured
                                    | crate::SwapFaultError::PageLost,
                                ) => {
                                    if handle_bus_fault(
                                        &mut process,
                                        &mut context,
                                        &shared,
                                        instance_id,
                                        address,
                                    )
                                    .await
                                    {
                                        break;
                                    }
                                }
                            }
                        }
                        Err(NativeError::OutOfMemory) => {
                            shared.record_fatal(native_error(NativeError::OutOfMemory));
                            process.terminate_group(helios_unix::ChildTermination::Killed);
                            break;
                        }
                        Err(NativeError::NotMapped)
                            if !present
                                && !access.contains(PageFlags::EXECUTE)
                                && shared
                                    .stack_growth(process.limit(Resource::Stack).current)
                                    .contains(address) =>
                        {
                            let page = VirtRange::new(address.page_floor(), PhysFrame::SIZE);
                            match shared
                                .space
                                .map(page, &[], PageFlags::READ | PageFlags::WRITE)
                            {
                                // Commit the new stack page in the same fault
                                // rather than taking a second fault on resume;
                                // `Overlap` means a sibling thread already
                                // mapped or grew this page concurrently.
                                Ok(()) | Err(NativeError::Overlap) => {
                                    match shared.space.resolve_fault(address, access) {
                                        Ok(()) | Err(NativeError::Swapped) => {}
                                        Err(NativeError::OutOfMemory) => {
                                            shared.record_fatal(native_error(
                                                NativeError::OutOfMemory,
                                            ));
                                            process.terminate_group(
                                                helios_unix::ChildTermination::Killed,
                                            );
                                            break;
                                        }
                                        Err(NativeError::NotMapped) => {
                                            if handle_unresolvable_fault(
                                                &mut process,
                                                &mut context,
                                                &shared,
                                                instance_id,
                                                fault,
                                            )
                                            .await
                                            {
                                                break;
                                            }
                                        }
                                        Err(error) => panic!(
                                            "resolving a stack-growth fault on {page:?}: {error}"
                                        ),
                                    }
                                }
                                Err(NativeError::OutOfMemory) => {
                                    shared.record_fatal(native_error(NativeError::OutOfMemory));
                                    process.terminate_group(helios_unix::ChildTermination::Killed);
                                    break;
                                }
                                Err(error) => {
                                    panic!("growing a Linux stack into {page:?}: {error}")
                                }
                            }
                        }
                        Err(NativeError::BackingFault) => {
                            if handle_backing_fault_boxed(
                                &mut process,
                                &mut context,
                                &shared,
                                &platform,
                                instance_id,
                                fault,
                                address,
                            )
                            .await
                            {
                                break;
                            }
                        }
                        Err(NativeError::NotMapped) => {
                            if handle_unresolvable_fault(
                                &mut process,
                                &mut context,
                                &shared,
                                instance_id,
                                fault,
                            )
                            .await
                            {
                                break;
                            }
                        }
                        Err(error) => panic!("resolving a page fault at {address:?}: {error}"),
                    }
                }
                _ => {
                    if handle_unresolvable_fault(
                        &mut process,
                        &mut context,
                        &shared,
                        instance_id,
                        fault,
                    )
                    .await
                    {
                        break;
                    }
                }
            },
        }
    }
    let memory = shared.linux_memory(None);
    flush_shared_mappings_boxed(&process, &memory, &mut platform).await;
    if process.observer().all_threads_exited() {
        let now_secs = (syscall::System::realtime_nanos(&platform) / 1_000_000_000) as i64;
        process.cleanup_ipc_on_exit(now_secs, &mut platform);
    }
    ThreadRunEnd::Exited
}

/// Drives a process's `ITIMER_REAL` (`alarm` / `setitimer`) asynchronously
/// until every thread of the process has exited, without holding any spin lock
/// across `.await`.
async fn drive_real_timer<CpuImpl, Net, StorageImpl, VsockImpl>(
    cpu: CpuImpl,
    timer: crate::Timer<CpuImpl>,
    runtime_state: HostRuntimeState<CpuImpl, Net, StorageImpl, VsockImpl>,
    proc_signals: Arc<ProcessSignals>,
    observer: syscall::ProcessObserver,
) where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    loop {
        let mut group_wait = observer.waiter();
        let mut timer_wait = proc_signals.real_timer_waiter();
        if observer.all_threads_exited() || observer.group_ended() {
            return;
        }
        let now = runtime_state.uptime_nanos(cpu.now().ticks());
        if proc_signals.fire_real_timer_if_due(now) {
            continue;
        }
        let deadline = proc_signals.next_real_timer_deadline();
        match deadline {
            None => {
                core::future::poll_fn(|cx| {
                    if observer.poll_changed(cx, &mut group_wait).is_ready()
                        || proc_signals
                            .poll_real_timer_changed(cx, &mut timer_wait)
                            .is_ready()
                    {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
            }
            Some((target_ns, _generation)) => {
                let remaining = target_ns.saturating_sub(now);
                let sleep = timer.sleep_for(Duration::from_nanos(remaining));
                let mut sleep = core::pin::pin!(sleep);
                core::future::poll_fn(|cx| {
                    if observer.poll_changed(cx, &mut group_wait).is_ready()
                        || proc_signals
                            .poll_real_timer_changed(cx, &mut timer_wait)
                            .is_ready()
                        || sleep.as_mut().poll(cx).is_ready()
                    {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
            }
        }
    }
}

/// Computes the initial stack top and, when `abi` supplies a sigreturn
/// trampoline (AArch64), maps it at the top of `user` above an unmapped guard
/// page so it never collides with `brk` growth at `image_end`.
fn map_sigreturn_trampoline<Space: UserSpace>(
    space: &Space,
    user: VirtRange,
    abi: Abi,
) -> Result<(u64, u64), NativeError> {
    if let Some(code) = abi.sigreturn_trampoline_code() {
        let trampoline = VirtAddr::new(user.end().raw() - PhysFrame::SIZE);
        space.map(
            VirtRange::new(trampoline, PhysFrame::SIZE),
            code,
            PageFlags::READ | PageFlags::EXECUTE,
        )?;
        Ok((
            (user.end().raw() - 2 * PhysFrame::SIZE) as u64,
            trampoline.raw() as u64,
        ))
    } else {
        Ok(((user.end().raw() - PhysFrame::SIZE) as u64, 0))
    }
}

/// One demand-paged file-backed ELF segment VMA produced by `map_linux_image`
/// and registered on the process's VMA table before execution begins.
struct InitialFileVma {
    start: u64,
    len: u64,
    file: FsDescriptor,
    file_offset: u64,
    file_limit: Option<u64>,
    may_exec: bool,
    writable: bool,
}

struct MappedLinuxImage<Native: NativeExecution> {
    space: Arc<Native::Space>,
    context: Native::Context,
    user: VirtRange,
    stack_top: u64,
    stack_base: usize,
    image_end: usize,
    sigreturn_trampoline: u64,
    program_break: u64,
    maps: Vec<crate::ProcMapEntry>,
    initial_vmas: Vec<InitialFileVma>,
    auxv: Vec<u8>,
}

fn populate_proc_maps(record: &mut crate::ProcProcessRecord, maps: Vec<crate::ProcMapEntry>) {
    let total_bytes: u64 = maps.iter().fold(0u64, |acc, m| {
        acc.saturating_add(m.end.saturating_sub(m.start))
    });
    record.vm_size_bytes = total_bytes;
    record.maps = maps;
}

fn remove_proc_map_range(maps: &mut Vec<crate::ProcMapEntry>, start: u64, end: u64) {
    let mut next = Vec::with_capacity(maps.len() + 1);
    for m in maps.drain(..) {
        if m.end <= start || m.start >= end {
            next.push(m);
            continue;
        }
        if m.start < start {
            next.push(crate::ProcMapEntry {
                start: m.start,
                end: start,
                readable: m.readable,
                writable: m.writable,
                executable: m.executable,
                shared: m.shared,
                offset: m.offset,
                pathname: m.pathname.clone(),
            });
        }
        if m.end > end {
            let delta = end - m.start;
            next.push(crate::ProcMapEntry {
                start: end,
                end: m.end,
                readable: m.readable,
                writable: m.writable,
                executable: m.executable,
                shared: m.shared,
                offset: m.offset.saturating_add(delta),
                pathname: m.pathname,
            });
        }
    }
    *maps = next;
}

fn build_live_proc_maps<Space: UserSpace>(
    space: &Space,
    user: VirtRange,
    initial_maps: &[crate::ProcMapEntry],
    snapshot: &syscall::ProcMapsSnapshot,
) -> Vec<crate::ProcMapEntry> {
    let page_size = PhysFrame::SIZE as u64;
    let brk_start = snapshot.brk_start;
    let brk_end = snapshot.brk_current.next_multiple_of(page_size);
    let mut out: Vec<crate::ProcMapEntry> = Vec::new();
    let mut cursor = user.start.raw() as u64;
    let user_end = user.end().raw() as u64;
    let mut boundaries: Vec<u64> = Vec::new();

    while cursor < user_end {
        let range = page_range(cursor, user_end - cursor);
        let Some(mapping) = space.mapping(range) else {
            break;
        };
        let r_start = mapping.range.start.raw() as u64;
        let r_end = mapping.range.end().raw() as u64;
        if r_end <= cursor {
            break;
        }
        cursor = r_end;

        let readable = mapping.flags.contains(PageFlags::READ);
        let writable = mapping.flags.contains(PageFlags::WRITE);
        let executable = mapping.flags.contains(PageFlags::EXECUTE);

        boundaries.clear();
        boundaries.push(r_start);
        boundaries.push(r_end);
        for m in initial_maps {
            if m.start < r_end && m.end > r_start {
                boundaries.push(m.start.max(r_start));
                boundaries.push(m.end.min(r_end));
            }
        }
        for m in &snapshot.shared {
            if m.start < r_end && m.end > r_start {
                boundaries.push(m.start.max(r_start));
                boundaries.push(m.end.min(r_end));
            }
        }
        for m in &snapshot.meta {
            if m.start < r_end && m.end > r_start {
                boundaries.push(m.start.max(r_start));
                boundaries.push(m.end.min(r_end));
            }
        }
        if brk_start < brk_end && brk_start < r_end && brk_end > r_start {
            boundaries.push(brk_start.max(r_start));
            boundaries.push(brk_end.min(r_end));
        }
        boundaries.sort_unstable();
        boundaries.dedup();

        for win in boundaries.windows(2) {
            let s = win[0];
            let e = win[1];
            if s >= e {
                continue;
            }
            let shared_entry = snapshot.shared.iter().find(|m| s >= m.start && e <= m.end);
            let meta_entry = snapshot.meta.iter().find(|m| s >= m.start && e <= m.end);
            let init_entry = initial_maps.iter().find(|m| s >= m.start && e <= m.end);

            let shared = shared_entry.is_some_and(|m| m.is_shared);
            let offset = shared_entry.map_or(0, |m| m.offset.saturating_add(s - m.start));
            let pathname = if let Some(name) = meta_entry.and_then(|m| m.anon_name.as_deref()) {
                alloc::format!("[anon:{name}]")
            } else if let Some(init) = init_entry {
                init.pathname.clone()
            } else if shared_entry.is_some() {
                String::new()
            } else if brk_start < brk_end && s >= brk_start && e <= brk_end {
                String::from("[heap]")
            } else {
                String::new()
            };

            if let Some(prev) = out.last_mut()
                && prev.end == s
                && prev.readable == readable
                && prev.writable == writable
                && prev.executable == executable
                && prev.shared == shared
                && prev.pathname == pathname
                && ((prev.offset == 0 && offset == 0)
                    || prev.offset.saturating_add(prev.end - prev.start) == offset)
            {
                prev.end = e;
                continue;
            }
            out.push(crate::ProcMapEntry {
                start: s,
                end: e,
                readable,
                writable,
                executable,
                shared,
                offset,
                pathname,
            });
        }
    }
    out
}

fn parsed_image_from_memory(
    bytes: &[u8],
    abi: Abi,
    user_end: u64,
    as_interpreter: bool,
) -> Result<elf::ParsedImage, ProgramExecError> {
    let header_info =
        elf::HeaderInfo::parse(bytes, bytes.len() as u64, abi).map_err(image_error)?;
    let phdr_end = header_info.phoff as usize + header_info.phdr_bytes_len;
    let (mut parsed, interp_range) = elf::ParsedImage::parse_headers(
        header_info,
        &bytes[header_info.phoff as usize..phdr_end],
        bytes.len() as u64,
        user_end,
    )
    .map_err(image_error)?;
    if let Some((interp_off, interp_len)) = interp_range {
        if as_interpreter {
            return Err(image_error(elf::Error::InvalidInterpreter));
        }
        let start = interp_off as usize;
        parsed
            .set_interpreter_bytes(&bytes[start..start + interp_len])
            .map_err(image_error)?;
    }
    Ok(parsed)
}

fn map_elf_segments<Space: UserSpace>(
    space: &Space,
    image: &Image<'_>,
    load_bias: u64,
    pathname: &str,
    maps: &mut Vec<crate::ProcMapEntry>,
) -> Result<(), ProgramExecError> {
    let page_size = PhysFrame::SIZE as u64;
    let mask = page_size - 1;
    for segment in image.segments_at(load_bias) {
        let mut flags = PageFlags::READ;
        flags.set(PageFlags::WRITE, segment.writable);
        flags.set(PageFlags::EXECUTE, segment.executable);
        let range = VirtRange::new(
            VirtAddr::new(segment.address as usize),
            segment.memory_size as usize,
        );
        space
            .map(range, segment.bytes, flags)
            .map_err(native_error)?;
        let start = segment.address & !mask;
        let end = segment
            .address
            .saturating_add(segment.memory_size)
            .next_multiple_of(page_size);
        maps.push(crate::ProcMapEntry {
            start,
            end,
            readable: true,
            writable: segment.writable,
            executable: segment.executable,
            shared: false,
            offset: 0,
            pathname: String::from(pathname),
        });
    }
    Ok(())
}

/// Maps a file-backed ELF image (`ElfSource::File`) on demand: page-congruent
/// `PT_LOAD` prefixes reserve `RegionKind::PrivateFile` with zero upfront
/// frames (faulting lazily through [`crate::FilePageCache`] and sharing clean
/// read-only/executable frames across processes), while pure `.bss` tails
/// reserve demand-zero `RegionKind::PrivateAnonymous`.
#[expect(
    clippy::too_many_arguments,
    reason = "maps a validated file-backed ELF image into a user address space with optional container fs fallback, placement bias, pathname, and proc/VMA collectors"
)]
async fn map_elf_file_segments<Space: UserSpace, StorageImpl: crate::Storage>(
    space: &Space,
    container_fs: &crate::ContainerFilesystem<StorageImpl>,
    headers: &elf::ParsedImage,
    file: &FsDescriptor,
    load_bias: u64,
    pathname: &str,
    maps: &mut Vec<crate::ProcMapEntry>,
    initial_vmas: &mut Vec<InitialFileVma>,
) -> Result<(), ProgramExecError> {
    let page_size = PhysFrame::SIZE as u64;
    let mask = page_size - 1;
    let demand_capable = space.supports_demand_backing();
    for seg in headers.load_segments_at(load_bias) {
        let mut flags = PageFlags::READ;
        flags.set(PageFlags::WRITE, seg.writable);
        flags.set(PageFlags::EXECUTE, seg.executable);
        if demand_capable {
            match seg.demand_plan() {
                elf::DemandSegmentPlan::PageAligned {
                    file_vaddr,
                    file_map_len,
                    file_start,
                    file_limit,
                    anon_vaddr,
                    anon_len,
                } => {
                    if file_map_len > 0 {
                        space
                            .map_region(
                                page_range(file_vaddr, file_map_len),
                                flags,
                                RegionKind::PrivateFile,
                            )
                            .map_err(native_error)?;
                        initial_vmas.push(InitialFileVma {
                            start: file_vaddr,
                            len: file_map_len,
                            file: file.clone(),
                            file_offset: file_start,
                            file_limit: Some(file_limit),
                            may_exec: true,
                            writable: seg.writable,
                        });
                        maps.push(crate::ProcMapEntry {
                            start: file_vaddr,
                            end: file_vaddr.saturating_add(file_map_len),
                            readable: true,
                            writable: seg.writable,
                            executable: seg.executable,
                            shared: false,
                            offset: file_start,
                            pathname: String::from(pathname),
                        });
                    }
                    if anon_len > 0 {
                        space
                            .map_region(
                                page_range(anon_vaddr, anon_len),
                                flags,
                                RegionKind::PrivateAnonymous,
                            )
                            .map_err(native_error)?;
                        maps.push(crate::ProcMapEntry {
                            start: anon_vaddr,
                            end: anon_vaddr.saturating_add(anon_len),
                            readable: true,
                            writable: seg.writable,
                            executable: seg.executable,
                            shared: false,
                            offset: 0,
                            pathname: String::from(pathname),
                        });
                    }
                }
                elf::DemandSegmentPlan::UnalignedCopy {
                    vaddr,
                    file_offset,
                    file_size,
                    memory_size,
                } => {
                    let bytes = if file_size > 0 {
                        container_fs
                            .read_descriptor_at(file, file_offset, file_size as usize)
                            .await
                            .map_err(map_fs_op_error_to_program)?
                    } else {
                        Bytes::new()
                    };
                    let range = VirtRange::new(VirtAddr::new(vaddr as usize), memory_size as usize);
                    space.map(range, &bytes, flags).map_err(native_error)?;
                    let start = vaddr & !mask;
                    let end = vaddr
                        .saturating_add(memory_size)
                        .next_multiple_of(page_size);
                    maps.push(crate::ProcMapEntry {
                        start,
                        end,
                        readable: true,
                        writable: seg.writable,
                        executable: seg.executable,
                        shared: false,
                        offset: 0,
                        pathname: String::from(pathname),
                    });
                }
            }
        } else {
            // Synthetic in-memory test doubles without demand-backing support
            // receive segment bytes directly.
            let page_off = seg.vaddr & mask;
            let (addr, mem_len, read_off, read_len) = if seg.file_size > 0
                && seg.file_offset >= page_off
                && page_off == (seg.file_offset & mask)
            {
                (
                    seg.vaddr - page_off,
                    page_off + seg.memory_size,
                    seg.file_offset - page_off,
                    page_off + seg.file_size,
                )
            } else {
                (seg.vaddr, seg.memory_size, seg.file_offset, seg.file_size)
            };
            let bytes = if read_len > 0 {
                container_fs
                    .read_descriptor_at(file, read_off, read_len as usize)
                    .await
                    .map_err(map_fs_op_error_to_program)?
            } else {
                Bytes::new()
            };
            let range = VirtRange::new(VirtAddr::new(addr as usize), mem_len as usize);
            space.map(range, &bytes, flags).map_err(native_error)?;
            let start = addr & !mask;
            let end = addr.saturating_add(mem_len).next_multiple_of(page_size);
            maps.push(crate::ProcMapEntry {
                start,
                end,
                readable: true,
                writable: seg.writable,
                executable: seg.executable,
                shared: false,
                offset: read_off,
                pathname: String::from(pathname),
            });
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "maps a validated Linux executable and optional interpreter with container fs, entropy, argv, env, credentials, and AT_SECURE flag"
)]
async fn map_linux_image<Native: NativeExecution, StorageImpl: crate::Storage>(
    native: &Native,
    entropy: &crate::RootEntropy,
    container_fs: &crate::ContainerFilesystem<StorageImpl>,
    executable: &LinuxExecutable,
    argv: &[String],
    environment: &[String],
    credentials: &syscall::Credentials,
    secure: bool,
) -> Result<MappedLinuxImage<Native>, ProgramExecError> {
    let limit = user_end(native);
    let main_parsed = match &executable.image {
        ElfSource::Memory(bytes) => {
            Image::parse(bytes, executable.abi, limit).map_err(image_error)?;
            parsed_image_from_memory(bytes, executable.abi, limit, false)?
        }
        ElfSource::File { headers, .. } => headers.clone(),
    };
    let interp_parsed = match &executable.interpreter {
        Some(ElfSource::Memory(bytes)) => {
            Image::parse_interpreter(bytes, executable.abi, limit).map_err(image_error)?;
            Some(parsed_image_from_memory(
                bytes,
                executable.abi,
                limit,
                true,
            )?)
        }
        Some(ElfSource::File { headers, .. }) => Some(headers.clone()),
        None => {
            if main_parsed.interpreter().is_some() {
                return Err(image_error(elf::Error::InvalidInterpreter));
            }
            None
        }
    };

    let space = Arc::new(native.create_space().map_err(native_error)?);
    let user = native.user_range();
    let (top, sigreturn_trampoline) =
        map_sigreturn_trampoline(&*space, user, executable.abi).map_err(native_error)?;

    let page_size = PhysFrame::SIZE as u64;
    let placement = elf::plan_placement_parsed(
        &main_parsed,
        interp_parsed.as_ref(),
        user.start.raw() as u64,
        top,
        page_size,
    )
    .map_err(image_error)?;

    let mut maps = Vec::new();
    let mut initial_vmas = Vec::new();
    let exe_map_name = executable
        .path
        .as_deref()
        .or_else(|| argv.first().map(String::as_str))
        .unwrap_or("");
    match &executable.image {
        ElfSource::Memory(bytes) => {
            let image = Image::parse(bytes, executable.abi, limit).map_err(image_error)?;
            map_elf_segments(
                &*space,
                &image,
                placement.main_bias,
                exe_map_name,
                &mut maps,
            )?;
        }
        ElfSource::File { headers, file, .. } => {
            map_elf_file_segments(
                &*space,
                container_fs,
                headers,
                file,
                placement.main_bias,
                exe_map_name,
                &mut maps,
                &mut initial_vmas,
            )
            .await?;
        }
    }
    if let (Some(interp_src), Some(interp_bias)) =
        (&executable.interpreter, placement.interpreter_bias)
    {
        match interp_src {
            ElfSource::Memory(bytes) => {
                let interp =
                    Image::parse_interpreter(bytes, executable.abi, limit).map_err(image_error)?;
                map_elf_segments(&*space, &interp, interp_bias, "[interp]", &mut maps)?;
            }
            ElfSource::File { headers, file, .. } => {
                map_elf_file_segments(
                    &*space,
                    container_fs,
                    headers,
                    file,
                    interp_bias,
                    "[interp]",
                    &mut maps,
                    &mut initial_vmas,
                )
                .await?;
            }
        }
    }

    let arguments: Vec<&[u8]> = argv.iter().map(String::as_bytes).collect();
    let variables: Vec<&[u8]> = environment.iter().map(String::as_bytes).collect();
    let mut random = [0; 16];
    entropy.fill(&mut random);
    let executable_name = executable
        .path
        .as_deref()
        .map(str::as_bytes)
        .or_else(|| arguments.first().copied())
        .unwrap_or(b"");
    let stack = helios_linux::stack::build(
        &helios_linux::stack::Startup {
            entry: placement.main_entry,
            page_size,
            headers: placement.program_headers,
            interpreter_base: placement.at_base,
            flags: 0,
            random,
            arguments: &arguments,
            environment: &variables,
            executable: executable_name,
            uid: credentials.user.real,
            euid: credentials.user.effective,
            gid: credentials.group.real,
            egid: credentials.group.effective,
            secure,
        },
        top,
    )
    .map_err(|_| ProgramExecError {
        kind: ProgramExecErrorKind::InvalidPath,
        detail: ProgramExecErrorDetail::InvalidProgramPath,
    })?;
    if stack.base <= placement.image_end {
        return Err(ProgramExecError {
            kind: ProgramExecErrorKind::OutOfMemory,
            detail: ProgramExecErrorDetail::NativeMemoryExhausted,
        });
    }
    space
        .map(
            VirtRange::new(VirtAddr::new(stack.base as usize), stack.bytes.len()),
            &stack.bytes,
            PageFlags::READ | PageFlags::WRITE,
        )
        .map_err(native_error)?;
    maps.push(crate::ProcMapEntry {
        start: stack.base,
        end: stack.base.saturating_add(stack.bytes.len() as u64),
        readable: true,
        writable: true,
        executable: false,
        shared: false,
        offset: 0,
        pathname: String::from("[stack]"),
    });
    if sigreturn_trampoline != 0 {
        maps.push(crate::ProcMapEntry {
            start: sigreturn_trampoline,
            end: sigreturn_trampoline.saturating_add(page_size),
            readable: true,
            writable: false,
            executable: true,
            shared: false,
            offset: 0,
            pathname: String::from("[vdso]"),
        });
    }
    let context = native
        .create_context(
            VirtAddr::new(placement.initial_pc as usize),
            VirtAddr::new(stack.pointer as usize),
        )
        .map_err(native_error)?;
    Ok(MappedLinuxImage {
        space,
        context,
        user,
        stack_top: top,
        stack_base: stack.base as usize,
        image_end: placement.image_end as usize,
        sigreturn_trampoline,
        program_break: placement.program_break,
        maps,
        initial_vmas,
        auxv: stack.auxv,
    })
}

/// Drives a Linux process (either a root launch or a forked child) across its
/// initial image and any subsequent `execve`/`execveat` replacements — whether
/// Linux ELF or Wasm/WASIX — until the process terminates.
async fn drive_linux_process_lifecycle<CpuImpl, Net, StorageImpl, VsockImpl>(
    mut context: <CpuImpl::Native as NativeExecution>::Context,
    mut process: Process<LinuxResources<Net, VsockImpl>>,
    mut shared: NativeLinuxShared<CpuImpl, Net, StorageImpl, VsockImpl>,
    root_guard: Option<crate::ContainerProcessGuard>,
    timeline: phases::Timeline,
) -> Result<ChildExit, ProgramExecError>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let _root_guard = root_guard;
    shared
        .container
        .namespaces_root()
        .registry()
        .register_process_set(&shared.pid_chain, &shared.namespaces);
    let _proc_guard = ProcProcessGuard {
        entries: shared
            .proc_entries
            .iter()
            .map(|(reg, pid_in_ns, _)| (reg.clone(), *pid_in_ns))
            .collect(),
        ns_registry: shared.container.namespaces_root().registry().clone(),
        pid_chain: shared.pid_chain.clone(),
    };
    loop {
        let cpu = shared.cpu.clone();
        let pid = process.pid();
        {
            let comm = process_comm_from_exe(&shared.exe_path);
            let pgid = shared.proc_signals.pgid();
            let cwd = shared.cwd_handle.lock().clone();
            let creds = shared.credentials_handle.lock().clone();
            let fds = snapshot_process_fds(&shared.descriptors_handle.lock());
            let user_ns = shared.current_user_ns();
            let ns_ids = shared.proc_ns_ids();
            let initial_maps = shared.maps.lock().clone();
            let maps_snapshot = shared.maps_source.snapshot();
            let live_maps =
                build_live_proc_maps(&*shared.space, shared.user, &initial_maps, &maps_snapshot);
            let vm_rss_bytes = shared.space.resident_bytes();
            let vm_swap_bytes = shared.space.swapped_bytes();
            let swap_space_id = shared.swap_registration.space_id();
            for (reg, pid_in_ns, ppid_in_ns) in &shared.proc_entries {
                let mut rec = crate::ProcProcessRecord::minimal(
                    *pid_in_ns,
                    *ppid_in_ns,
                    comm.clone(),
                    shared.exe_path.clone(),
                );
                rec.pgid = pgid;
                rec.sid = *pid_in_ns;
                rec.argv = shared.argv.clone();
                rec.env = shared.env.clone();
                rec.auxv = shared.auxv.clone();
                rec.cwd = cwd.clone();
                rec.credentials = creds.clone();
                rec.user_ns = user_ns.clone();
                rec.ns_ids = ns_ids;
                rec.fds = fds.clone();
                if let Some(existing) = reg.process(*pid_in_ns) {
                    rec.oom_score_adj = existing.oom_score_adj;
                    rec.oom_score_adj_min = existing.oom_score_adj_min;
                } else if *ppid_in_ns != 0
                    && let Some(parent) = reg.process(*ppid_in_ns)
                {
                    rec.oom_score_adj = parent.oom_score_adj;
                    rec.oom_score_adj_min = parent.oom_score_adj_min;
                }
                populate_proc_maps(&mut rec, live_maps.clone());
                rec.vm_rss_bytes = vm_rss_bytes;
                rec.vm_swap_bytes = vm_swap_bytes;
                rec.swap_space_id = swap_space_id;
                reg.register_process(rec);
            }
        }
        let observer = process.observer();
        let proc_signals = process.process_signals();
        let main_platform = LinuxThreadPlatform::new(shared.clone(), pid);
        let real_timer_driver = drive_real_timer(
            cpu.clone(),
            shared.timer.clone(),
            shared.runtime_state.clone(),
            proc_signals.clone(),
            observer.clone(),
        );
        let mut main_exec: Option<ExecHandoff<CpuImpl, Net, StorageImpl, VsockImpl>> = None;
        let main_and_siblings = async {
            match drive_linux_thread_boxed(context, process, main_platform).await {
                ThreadRunEnd::Exec(prepared, exec_proc) => {
                    // Condemn any sibling threads so they drain before the
                    // address space is replaced.
                    observer.terminate_group(helios_unix::ChildTermination::Exited(0));
                    main_exec = Some((prepared, exec_proc));
                    return;
                }
                ThreadRunEnd::Exited => {}
            }

            // Wait for every live sibling thread to exit, still honouring
            // external signals and instance kills while `main` is already gone.
            loop {
                let mut group_wait = observer.waiter();
                let mut signal_wait = shared.signal_state.wait_state();
                let mut kill_wait = shared.launched_instance.arm_kill_wait();
                if let Some(reason) = shared.launched_instance.pending_kill() {
                    match reason {
                        crate::KillReason::Operator | crate::KillReason::RequesterGone => {
                            observer.terminate_group(helios_unix::ChildTermination::Killed);
                        }
                        crate::KillReason::OutOfMemory
                        | crate::KillReason::SupervisorRestart
                        | crate::KillReason::StoreFailed => {
                            shared.record_fatal(map_program_runtime_error(wasmtime::Error::from(
                                crate::InstanceKilled { reason },
                            )));
                            observer.terminate_group(helios_unix::ChildTermination::Killed);
                        }
                    }
                } else if !observer.group_ended() {
                    forward_external_signals(&proc_signals, &shared.signal_state);
                }
                if observer.all_threads_exited() {
                    break;
                }
                core::future::poll_fn(|cx| {
                    let group_changed = observer.poll_changed(cx, &mut group_wait).is_ready();
                    let signalled = shared
                        .signal_state
                        .poll_changed(cx, &mut signal_wait)
                        .is_ready();
                    let killed = shared
                        .launched_instance
                        .poll_kill_wait(cx, &mut kill_wait)
                        .is_ready();
                    if group_changed || signalled || killed {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
            }
        };
        futures::future::join(main_and_siblings, real_timer_driver).await;

        // Wait for every detached thread task to drop its `Process` and
        // `Arc<Space>` before committing exec or reporting `ChildExit`.
        shared.wait_tasks_drained().await;

        let exec_request = main_exec.or_else(|| shared.exec_handoff.lock().take());
        if let Some((prepared, mut exec_proc)) = exec_request {
            match *prepared {
                PreparedExec::Linux {
                    executable,
                    exe_path,
                    argv,
                    env,
                    credentials,
                    secure,
                } => {
                    let native = cpu.native().map_err(native_unavailable)?;
                    let exec_fs = shared.current_filesystem();
                    let mapped = Box::pin(map_linux_image(
                        native,
                        shared.runtime_state.root_entropy(),
                        &exec_fs,
                        &executable,
                        &argv,
                        &env,
                        &credentials,
                        secure,
                    ))
                    .await?;
                    let mut exec_platform =
                        LinuxThreadPlatform::new(shared.clone(), exec_proc.pid());
                    let now_secs =
                        (syscall::System::realtime_nanos(&exec_platform) / 1_000_000_000) as i64;
                    exec_proc.detach_sysv_shm(now_secs, &mut exec_platform);
                    exec_proc.commit_linux_exec(mapped.program_break, credentials);
                    for vma in mapped.initial_vmas {
                        exec_proc.register_private_file_vma(
                            vma.start,
                            vma.len,
                            vma.file,
                            vma.file_offset,
                            vma.file_limit,
                            vma.may_exec,
                            vma.writable,
                        );
                    }
                    exec_proc.sync_memfds(&exec_platform);
                    shared.container.memfds().reap_unreferenced();
                    drop(exec_platform);
                    let next_swap_registration =
                        Arc::new(shared.exec_runtime.native_spaces.register(
                            mapped.space.clone(),
                            crate::MemoryOwner::new(shared.launched_instance.id().raw()),
                            shared.runtime_state.uptime_nanos(shared.cpu.now().ticks()),
                        ));
                    let next_shared = Arc::new(LinuxShared {
                        cpu: shared.cpu.clone(),
                        timer: shared.timer.clone(),
                        spawner: shared.spawner.clone(),
                        runtime_state: shared.runtime_state.clone(),
                        exec_runtime: shared.exec_runtime.clone(),
                        read_serial: shared.read_serial,
                        write_serial: shared.write_serial,
                        output_mode: shared.output_mode.clone(),
                        launched_instance: shared.launched_instance.clone(),
                        signal_state: shared.signal_state.clone(),
                        container: shared.container.clone(),
                        namespaces: shared.namespaces.clone(),
                        user_ns_handle: exec_proc.user_ns_handle(),
                        pid_chain: shared.pid_chain.clone(),
                        proc_entries: shared.proc_entries.clone(),
                        unix_sockets: shared.unix_sockets.clone(),
                        grants: LinuxGrants::derive(shared.container.authority()),
                        pid: exec_proc.pid(),
                        ppid: shared.ppid,
                        exe_path,
                        argv,
                        env,
                        auxv: mapped.auxv,
                        cwd_handle: exec_proc.cwd_handle(),
                        descriptors_handle: exec_proc.descriptors_handle(),
                        credentials_handle: exec_proc.credentials_handle(),
                        maps_source: exec_proc.maps_source(),
                        proc_signals: exec_proc.process_signals(),
                        tty: spin::Mutex::new(shared.tty.lock().clone()),
                        serial_peek: spin::Mutex::new(core::mem::take(
                            &mut *shared.serial_peek.lock(),
                        )),
                        clock: spin::Mutex::new(crate::KernelClock::new(
                            shared.cpu.clone(),
                            shared.runtime_state.clone(),
                        )),
                        abi: executable.abi,
                        registers: executable.abi.system_call_registers(),
                        user: mapped.user,
                        stack_top: mapped.stack_top,
                        stack_base: mapped.stack_base,
                        image_end: mapped.image_end,
                        sigreturn_trampoline: mapped.sigreturn_trampoline,
                        maps: spin::Mutex::new(mapped.maps),
                        space: mapped.space,
                        swap_registration: next_swap_registration,
                        shared_mem: Arc::new(spin::Mutex::new(SharedMemoryTable::new())),
                        process_cpu_ticks: AtomicU64::new(
                            shared.process_cpu_ticks.load(Ordering::Relaxed),
                        ),
                        process_sys_ticks: AtomicU64::new(
                            shared.process_sys_ticks.load(Ordering::Relaxed),
                        ),
                        peak_rss_kib: AtomicU64::new(shared.current_rss_kib()),
                        syslog_cursor: spin::Mutex::new(*shared.syslog_cursor.lock()),
                        syslog_clear_after: AtomicU64::new(
                            shared.syslog_clear_after.load(Ordering::Relaxed),
                        ),
                        fatal_error: spin::Mutex::new(None),
                        exec_handoff: spin::Mutex::new(None),
                        running_tasks: AtomicUsize::new(0),
                        tasks_drained: helios_sync::Notify::new(),
                    });
                    // Drop the old `LinuxShared` and old address space before
                    // starting the replacement image.
                    drop(observer);
                    drop(proc_signals);
                    shared = next_shared;
                    context = mapped.context;
                    process = exec_proc;
                    continue;
                }
                PreparedExec::Wasm {
                    executable,
                    argv,
                    env,
                } => {
                    let mut exec_platform =
                        LinuxThreadPlatform::new(shared.clone(), exec_proc.pid());
                    let now_secs =
                        (syscall::System::realtime_nanos(&exec_platform) / 1_000_000_000) as i64;
                    exec_proc.detach_sysv_shm(now_secs, &mut exec_platform);
                    let (surviving_slots, ignored) = exec_proc.commit_wasm_exec();
                    shared
                        .container
                        .memfds()
                        .remove_process_fds(exec_proc.pid().get());
                    shared.container.memfds().reap_unreferenced();
                    drop(exec_platform);
                    let thread_signals = exec_proc.thread_signals().clone();
                    let descriptors = Preview1DescriptorTable::from_slots(surviving_slots);
                    let signal_dispositions: Vec<WasixSignalDisposition> = ignored
                        .into_iter()
                        .map(|sig| WasixSignalDisposition {
                            signal: sig.raw(),
                            action: WasixSignalDispositionAction::Ignore,
                        })
                        .collect();
                    let exec_runtime = shared.exec_runtime.clone();
                    let spawner = shared.spawner.clone();
                    let launched_instance = shared.launched_instance.clone();
                    let output_mode = shared.output_mode.clone();
                    let external_signal_state = shared.signal_state.clone();
                    let authority = shared.container.authority().clone();
                    // Reclaim the entire old Linux address space before
                    // instantiating the replacement Wasm image.
                    drop(observer);
                    drop(proc_signals);
                    drop(exec_proc);
                    drop(shared);

                    let wasm_runtime = exec_runtime
                        .wasm
                        .expect("PreparedExec::Wasm requires a Wasm runtime");
                    return exec_wasm_handoff_boxed(WasmExecHandoff {
                        exec_context: exec_runtime.exec_context,
                        argv,
                        env,
                        authority,
                        descriptors,
                        signal_dispositions,
                        spawner,
                        executable,
                        wasm_runtime,
                        launched_instance,
                        output_mode,
                        timeline,
                        thread_signals,
                        external_signal_state,
                    })
                    .await;
                }
            }
        }

        timeline.record(&cpu, LaunchPhase::GuestEnd);
        shared
            .container
            .pid_namespace()
            .record_usage(pid, shared.snapshot_usage());
        let instance_id = shared.launched_instance.id();
        let fatal = shared.take_fatal();
        let termination = observer.termination();
        let container = shared.container.clone();
        drop(observer);
        drop(proc_signals);
        drop(shared);
        container.memfds().remove_process_fds(pid.get());
        container.memfds().reap_unreferenced();

        return match fatal {
            Some(error) => Err(error),
            None => Ok(ChildExit {
                instance_id,
                termination,
                filesystem: None,
            }),
        };
    }
}

struct WasmExecHandoff<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    exec_context: ProgramExecContext<CpuImpl, Net, StorageImpl, VsockImpl>,
    argv: ProgramArgv,
    env: Vec<(String, String)>,
    authority: crate::ProcessAuthority,
    descriptors: Preview1DescriptorTable<Net, VsockImpl>,
    signal_dispositions: Vec<WasixSignalDisposition>,
    spawner: crate::InstanceSpawner<CpuImpl>,
    executable: ProgramExecutable<CpuImpl, Net, StorageImpl, VsockImpl>,
    wasm_runtime: LinuxWasmRuntime<CpuImpl, Net, StorageImpl, VsockImpl>,
    launched_instance: crate::RegisteredInstance,
    output_mode: OutputMode,
    timeline: phases::Timeline,
    thread_signals: Arc<syscall::ThreadSignalSlot>,
    external_signal_state: WasixSignalState,
}

#[inline(never)]
fn exec_wasm_handoff_boxed<CpuImpl, Net, StorageImpl, VsockImpl>(
    handoff: WasmExecHandoff<CpuImpl, Net, StorageImpl, VsockImpl>,
) -> core::pin::Pin<
    Box<
        impl core::future::Future<Output = Result<ChildExit, ProgramExecError>>
        + use<CpuImpl, Net, StorageImpl, VsockImpl>,
    >,
>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    Box::pin(async move {
        let WasmExecHandoff {
            exec_context,
            argv,
            env,
            authority,
            descriptors,
            signal_dispositions,
            spawner,
            executable,
            wasm_runtime,
            launched_instance,
            output_mode,
            timeline,
            thread_signals,
            external_signal_state,
        } = handoff;
        let wasm_signal_state = WasixSignalState::new();
        let wasm_task = Box::new(ProgramExecTask {
            exec_context,
            argv,
            env,
            authority,
            ipc_grants: crate::IpcEndpointGrants::new(),
            default_linux_image: None,
            inherited_sockets: crate::InheritedSockets::new(),
            cwd: None,
            filesystem: wasm_runtime.filesystem,
            // Exec keeps the process, so it keeps the process's limit.
            descriptors: DescriptorOrigin::SameProcess(descriptors),
            signal_state: wasm_signal_state.clone(),
            signal_dispositions,
            container: None,
            spawner,
            progress: wasm_runtime.progress,
            executable,
            engine: wasm_runtime.engine,
            runtime: wasm_runtime.runtime,
            preview1_core_linker: wasm_runtime.preview1_core_linker,
            shared_memory_pool: wasm_runtime.shared_memory_pool,
            core_module_instance_pre_cache: wasm_runtime.core_module_instance_pre_cache,
            launched_instance,
            output_mode,
            timeline,
        });
        let mut wasm_run = crate::exec::box_outlined(|| run_program_executable(wasm_task));
        // Bridge container Linux signals (`kill(pid, sig)` / `kill(-pgid, sig)`)
        // and parent external signals into the replacement Wasm/WASIX process
        // while it runs.
        let mut linux_sig_wait = thread_signals.signal_waiter();
        let mut ext_sig_wait = external_signal_state.wait_state();
        core::future::poll_fn(|cx| {
            while let Some(sig) = thread_signals.take_pending_signal() {
                wasm_signal_state.raise(sig);
            }
            while let Some(sig) = external_signal_state.take_pending() {
                wasm_signal_state.raise(sig);
            }
            if let Poll::Ready(result) = Pin::new(&mut wasm_run).poll(cx) {
                return Poll::Ready(result);
            }
            if thread_signals
                .poll_signal_waiter(cx, &mut linux_sig_wait)
                .is_ready()
            {
                while let Some(sig) = thread_signals.take_pending_signal() {
                    wasm_signal_state.raise(sig);
                }
                linux_sig_wait = thread_signals.signal_waiter();
                let _ = thread_signals.poll_signal_waiter(cx, &mut linux_sig_wait);
            }
            if external_signal_state
                .poll_changed(cx, &mut ext_sig_wait)
                .is_ready()
            {
                while let Some(sig) = external_signal_state.take_pending() {
                    wasm_signal_state.raise(sig);
                }
                ext_sig_wait = external_signal_state.wait_state();
                let _ = external_signal_state.poll_changed(cx, &mut ext_sig_wait);
            }
            Poll::Pending
        })
        .await
    })
}

#[inline(never)]
fn load_in_container_boxed<'a, CpuImpl, StorageImpl>(
    cpu: &'a CpuImpl,
    container: &'a crate::LinuxContainer<StorageImpl>,
    base_dir: &'a str,
    image: Bytes,
    path: Option<String>,
    credentials: &'a syscall::Credentials,
) -> core::pin::Pin<
    Box<
        impl core::future::Future<Output = Result<LinuxExecutable, ProgramExecError>>
        + use<'a, CpuImpl, StorageImpl>,
    >,
>
where
    CpuImpl: Cpu,
    StorageImpl: crate::Storage,
{
    Box::pin(LinuxExecutable::load_in_container(
        cpu,
        container,
        base_dir,
        image,
        path,
        credentials,
    ))
}

/// Launch parameters for a Linux process entering [`run_linux_process`].
pub(super) struct LinuxProcessLaunch<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    pub(super) argv: ProgramArgv,
    pub(super) env: Vec<(String, String)>,
    pub(super) container: Arc<crate::LinuxContainer<StorageImpl>>,
    pub(super) unix_sockets: LinuxUnixSocketRegistry<Net, VsockImpl>,
    pub(super) credentials: Option<syscall::Credentials>,
    pub(super) cwd: Option<String>,
    pub(super) inherited_sockets: crate::InheritedSockets,
    pub(super) descriptors: DescriptorOrigin<Net, VsockImpl>,
    pub(super) signal_state: WasixSignalState,
    pub(super) spawner: crate::InstanceSpawner<CpuImpl>,
    pub(super) launched_instance: crate::RegisteredInstance,
    pub(super) output_mode: OutputMode,
    pub(super) executable: LinuxExecutable,
}

/// Runs a Linux process inside `container` to its end: maps `executable`,
/// builds its initial stack from `argv` and `env`, allocates its container-local
/// PID (starting at 1), drives `main`, every thread spawned via `clone`/`clone3`,
/// forked children, and `execve`/`execveat` replacements (Linux ELF or Wasm),
/// and returns once the process has exited and released its resources.
pub(super) async fn run_linux_process<CpuImpl, Net, StorageImpl, VsockImpl>(
    exec_runtime: LinuxExecRuntime<CpuImpl, Net, StorageImpl, VsockImpl>,
    launch: LinuxProcessLaunch<CpuImpl, Net, StorageImpl, VsockImpl>,
    timeline: &phases::Timeline,
) -> Result<ChildExit, ProgramExecError>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let LinuxProcessLaunch {
        argv,
        env,
        container,
        unix_sockets,
        credentials,
        cwd,
        inherited_sockets,
        descriptors,
        signal_state,
        spawner,
        launched_instance,
        output_mode,
        executable,
    } = launch;
    let exec_context = exec_runtime.exec_context.clone();
    let instance_id = launched_instance.id();
    timeline.set_instance(instance_id);
    timeline.record(&exec_context.cpu, LaunchPhase::TaskBegin);
    let cpu = exec_context.cpu.clone();
    let native = cpu.native().map_err(native_unavailable)?;

    let argv = argv.into_vec();
    let environment: Vec<String> = env
        .into_iter()
        .map(|(name, value)| {
            let mut variable = String::with_capacity(name.len() + 1 + value.len());
            variable.push_str(&name);
            variable.push('=');
            variable.push_str(&value);
            variable
        })
        .collect();
    let mut credentials = credentials.unwrap_or_else(|| container.default_credentials().clone());
    container.clamp_credentials(&mut credentials);
    let executable =
        if executable.interpreter.is_none() && executable.interpreter_path(&cpu)?.is_some() {
            let base_dir = cwd
                .as_deref()
                .or_else(|| {
                    container
                        .authority()
                        .cwd()
                        .map(|preopen| preopen.guest_name())
                })
                .unwrap_or("/");
            match executable.image {
                ElfSource::Memory(bytes) => {
                    load_in_container_boxed(
                        &cpu,
                        &container,
                        base_dir,
                        bytes,
                        executable.path,
                        &credentials,
                    )
                    .await?
                }
                ElfSource::File {
                    headers,
                    file,
                    file_size,
                } => {
                    let interp_path = headers
                        .interpreter()
                        .expect("checked interpreter_path is_some");
                    let limit = user_end(native);
                    let (interp_file, interp_size, interp_head) =
                        Box::pin(open_interpreter_in_container(
                            container.filesystem(),
                            base_dir,
                            interp_path,
                            &credentials,
                        ))
                        .await
                        .map_err(map_fs_op_error_to_program)?;
                    let interp_headers = Box::pin(parse_elf_file_headers(
                        container.filesystem(),
                        &interp_file,
                        interp_size,
                        &interp_head,
                        executable.abi,
                        limit,
                        true,
                    ))
                    .await?;
                    LinuxExecutable {
                        image: ElfSource::File {
                            headers,
                            file,
                            file_size,
                        },
                        interpreter: Some(ElfSource::File {
                            headers: interp_headers,
                            file: interp_file,
                            file_size: interp_size,
                        }),
                        path: executable.path,
                        abi: executable.abi,
                        secure: executable.secure,
                    }
                }
            }
        } else {
            executable
        };
    let initial_secure = executable.secure
        || credentials.user.effective != credentials.user.real
        || credentials.group.effective != credentials.group.real;
    let mapped = Box::pin(map_linux_image(
        native,
        exec_context.runtime_state.root_entropy(),
        container.filesystem(),
        &executable,
        &argv,
        &environment,
        &credentials,
        initial_secure,
    ))
    .await?;

    let process_guard = container.allocate_process().map_err(|_| ProgramExecError {
        kind: ProgramExecErrorKind::OutOfMemory,
        detail: ProgramExecErrorDetail::ContainerRefused(crate::RuntimeMessage::of(
            "container PID namespace exhausted",
        )),
    })?;
    let pid = process_guard.pid();
    let mut table = match descriptors {
        DescriptorOrigin::Fresh => {
            let mut table = syscall::standard_streams::<LinuxResources<Net, VsockImpl>>();
            table.limit = exec_context
                .runtime_state
                .settings()
                .get::<DescriptorLimitSetting>();
            table
        }
        DescriptorOrigin::NewProcess(table) => table
            .for_new_process(
                exec_context
                    .runtime_state
                    .settings()
                    .get::<DescriptorLimitSetting>(),
            )
            .into_slots(),
        DescriptorOrigin::SameProcess(table) => table.into_slots(),
    };
    let inherited_unix_sockets =
        inherited_sockets_to_unix_sockets(&exec_context.runtime_state, inherited_sockets)?;
    for (index, socket) in inherited_unix_sockets.into_iter().enumerate() {
        let fd = 3 + index;
        if table.entries.len() <= fd {
            table.entries.resize(fd + 1, None);
        }
        table.entries[fd] = Some(helios_unix::FileDescriptorEntry::new(
            helios_unix::FileDescriptor::Socket(socket),
            false,
        ));
    }
    let initial_cwd = cwd.or_else(|| {
        container
            .authority()
            .cwd()
            .map(|preopen| String::from(preopen.guest_name()))
    });
    let process = Process::<LinuxResources<Net, VsockImpl>>::with_descriptors(
        executable.abi,
        pid,
        mapped.program_break,
        table,
        Start {
            credentials,
            memory_bytes: crate::machine_memory().usable_bytes as u64,
            futex: container.futex_table().clone(),
            pids: Some(container.pid_namespace().clone()),
            user_ns: Some(container.namespaces_root().root_user_ns().clone()),
            memory_id: Some(instance_id.raw()),
            cwd: initial_cwd,
            ..Start::default()
        },
    );
    for vma in mapped.initial_vmas {
        process.register_private_file_vma(
            vma.start,
            vma.len,
            vma.file,
            vma.file_offset,
            vma.file_limit,
            vma.may_exec,
            vma.writable,
        );
    }
    let exe_path = executable
        .path
        .clone()
        .or_else(|| argv.first().cloned())
        .unwrap_or_else(|| String::from("/"));
    let grants = LinuxGrants::derive(container.authority());
    let tty = LinuxTtyState::new(container.authority(), &output_mode, instance_id);
    let swap_registration = Arc::new(exec_runtime.native_spaces.register(
        mapped.space.clone(),
        crate::MemoryOwner::new(instance_id.raw()),
        exec_context.runtime_state.uptime_nanos(cpu.now().ticks()),
    ));
    let root_ns_set = container.namespaces_root().root_set();
    let root_pid_chain = process.pid_chain().to_vec();
    let root_proc_entries = alloc::vec![(container.proc_registry().clone(), pid.get(), 0)];
    let root_user_ns_handle = process.user_ns_handle();
    let shared = Arc::new(LinuxShared {
        cpu: cpu.clone(),
        timer: exec_context.timer.clone(),
        spawner,
        runtime_state: exec_context.runtime_state.clone(),
        read_serial: exec_context.read_serial,
        write_serial: exec_context.write_serial,
        exec_runtime,
        output_mode,
        launched_instance,
        signal_state,
        container,
        namespaces: root_ns_set,
        user_ns_handle: root_user_ns_handle,
        pid_chain: root_pid_chain,
        proc_entries: root_proc_entries,
        unix_sockets,
        grants,
        pid,
        ppid: 0,
        exe_path,
        argv,
        env: environment,
        auxv: mapped.auxv,
        cwd_handle: process.cwd_handle(),
        descriptors_handle: process.descriptors_handle(),
        credentials_handle: process.credentials_handle(),
        maps_source: process.maps_source(),
        proc_signals: process.process_signals(),
        tty: spin::Mutex::new(tty),
        serial_peek: spin::Mutex::new(Vec::new()),
        clock: spin::Mutex::new(crate::KernelClock::new(
            cpu.clone(),
            exec_context.runtime_state.clone(),
        )),
        abi: executable.abi,
        registers: executable.abi.system_call_registers(),
        user: mapped.user,
        stack_top: mapped.stack_top,
        stack_base: mapped.stack_base,
        image_end: mapped.image_end,
        sigreturn_trampoline: mapped.sigreturn_trampoline,
        maps: spin::Mutex::new(mapped.maps),
        space: mapped.space,
        swap_registration,
        shared_mem: Arc::new(spin::Mutex::new(SharedMemoryTable::new())),
        process_cpu_ticks: AtomicU64::new(0),
        process_sys_ticks: AtomicU64::new(0),
        peak_rss_kib: AtomicU64::new(0),
        syslog_cursor: spin::Mutex::new(0),
        syslog_clear_after: AtomicU64::new(0),
        fatal_error: spin::Mutex::new(None),
        exec_handoff: spin::Mutex::new(None),
        running_tasks: AtomicUsize::new(0),
        tasks_drained: helios_sync::Notify::new(),
    });

    timeline.record(&cpu, LaunchPhase::GuestBegin);
    drive_linux_process_lifecycle_boxed(
        mapped.context,
        process,
        shared,
        Some(process_guard),
        timeline.clone(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::{
        NativeSpace, UserMemoryPool, UserTranslation, install_user_memory_pool,
        installed_user_memory_pool,
    };
    use core::alloc::Layout;
    use core::ptr::NonNull;

    fn ensure_pool() {
        const POOL_BYTES: usize = 4 * 1024 * 1024;
        if installed_user_memory_pool().is_some() {
            return;
        }
        let layout = Layout::from_size_align(POOL_BYTES, PhysFrame::SIZE).expect("pool layout");
        // SAFETY: nonzero size, leaked for the lifetime of the test process.
        let base = unsafe { alloc::alloc::alloc_zeroed(layout) } as usize;
        assert!(base != 0, "pool backing");
        install_user_memory_pool(UserMemoryPool::single_node(1, &[(base, base + POOL_BYTES)]));
    }

    struct DummyTables;

    // SAFETY: host unit test uses `NativeSpace`'s direct-map operations only
    // and never enters hardware user mode.
    unsafe impl UserTranslation for DummyTables {
        fn install(&mut self, _: u64, _: u64, _: PageFlags) -> Result<(), NativeError> {
            Ok(())
        }
        fn uninstall(&mut self, _: u64) {}
        fn protect(&mut self, _: u64, _: PageFlags) {}
        fn invalidate(&self, _: u64, _: u64) {}
        fn physical(&self, frame: NonNull<u8>) -> u64 {
            frame.as_ptr() as u64
        }
        fn new_empty(&self) -> Result<Self, NativeError> {
            Ok(DummyTables)
        }
    }

    #[test]
    fn linux_memory_atomic_u32_ops_commit_discarded_pages_and_enforce_permissions() {
        ensure_pool();
        let start = PhysFrame::SIZE;
        let end = 1 << 32;
        let space = NativeSpace::new(DummyTables, start as u64, end as u64);
        let user = VirtRange::new(VirtAddr::new(start), end - start);
        let mut memory = LinuxMemory {
            space: &space,
            user,
            stack_growth: None,
            shared_mem: None,
            shared_files: None,
            swap: None,
            backing: NoBackingResolver,
        };

        let rw_addr = 0x10_000u64;
        memory
            .map_at(
                rw_addr,
                PhysFrame::SIZE as u64,
                PageFlags::READ | PageFlags::WRITE,
            )
            .unwrap();
        assert_eq!(
            poll_ready(memory.atomic_load_u32(rw_addr + 2)),
            Err(MemoryFault)
        );
        assert_eq!(
            poll_ready(memory.atomic_load_u32(0x20_000)),
            Err(MemoryFault)
        );
        assert_eq!(poll_ready(memory.atomic_load_u32(rw_addr)), Ok(0));

        // Discard leaves a zero-fill-on-demand page; atomic store commits a
        // fresh frame and writes the word.
        memory.discard(rw_addr, PhysFrame::SIZE as u64);
        assert_eq!(poll_ready(memory.atomic_load_u32(rw_addr)), Ok(0));
        poll_ready(memory.atomic_store_u32(rw_addr, 0x1234_5678)).unwrap();
        assert_eq!(poll_ready(memory.atomic_load_u32(rw_addr)), Ok(0x1234_5678));
        assert_eq!(
            poll_ready(memory.atomic_compare_exchange_u32(rw_addr, 9, 10)),
            Ok(Err(0x1234_5678))
        );
        assert_eq!(
            poll_ready(memory.atomic_compare_exchange_u32(rw_addr, 0x1234_5678, 0xdead_beef)),
            Ok(Ok(0x1234_5678))
        );
        assert_eq!(poll_ready(memory.atomic_load_u32(rw_addr)), Ok(0xdead_beef));

        // Narrowing to read-only keeps atomic loads working and refuses atomic
        // stores and CAS.
        memory
            .protect(rw_addr, PhysFrame::SIZE as u64, PageFlags::READ)
            .unwrap();
        assert_eq!(poll_ready(memory.atomic_load_u32(rw_addr)), Ok(0xdead_beef));
        assert_eq!(
            poll_ready(memory.atomic_store_u32(rw_addr, 1)),
            Err(MemoryFault)
        );
        assert_eq!(
            poll_ready(memory.atomic_compare_exchange_u32(rw_addr, 0xdead_beef, 1)),
            Err(MemoryFault)
        );
    }

    struct DummyThread;

    impl<R: Resources> Thread<R> for DummyThread {
        fn thread_pointer(&self) -> u64 {
            0
        }
        fn set_thread_pointer(&mut self, _: u64) -> Result<(), Denied> {
            Err(Denied)
        }
        fn spawn_thread(&mut self, _: Process<R>, _: SpawnedThread) -> Result<(), SpawnError> {
            unreachable!("no thread spawned")
        }
    }

    struct DummyOutput;

    impl syscall::Network<helios_unix::NoNetwork> for DummyOutput {
        fn to_ip(&self, address: core::convert::Infallible) -> syscall::IpAddr {
            match address {}
        }
        fn encode_ip(&self, _: syscall::IpAddr) -> core::convert::Infallible {
            unreachable!()
        }
    }

    impl Stdio for DummyOutput {
        async fn write(&mut self, _: Stream, _: &[u8]) -> Result<usize, WriteError> {
            Err(WriteError::Io)
        }
        async fn read_input(&mut self, _: usize) -> Result<Bytes, Denied> {
            Err(Denied)
        }
    }

    impl syscall::Clock for DummyOutput {
        fn now_nanos(&self) -> u64 {
            0
        }
        async fn sleep_until(&self, _: u64) {}
    }

    impl System for DummyOutput {
        fn realtime_nanos(&self) -> u64 {
            0
        }
        fn set_realtime_nanos(&mut self, _: u64) -> Result<(), Denied> {
            Err(Denied)
        }
        fn cpu_nanos(&self) -> u64 {
            0
        }
        fn fill_random(&mut self, _: &mut [u8]) {}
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

    impl Filesystem<syscall::NoBacking> for DummyOutput {}
    impl Tty for DummyOutput {}
    impl Drm<syscall::NoBacking> for DummyOutput {}
    impl syscall::UnixBridge<syscall::NoBacking> for DummyOutput {}

    #[test]
    fn linux_mmap_brk_and_mremap_commit_only_touched_pages() {
        use core::future::Future;
        use core::task::{Context, Poll, Waker};
        use helios_linux::syscall::dispatch;

        const MMAP: u64 = 9;
        const MUNMAP: u64 = 11;
        const BRK: u64 = 12;
        const MREMAP: u64 = 25;
        const PROT_RW: u64 = 0x3;
        const MAP_PRIVATE_ANON: u64 = 0x22;
        const MREMAP_MAYMOVE: u64 = 1;

        ensure_pool();
        let page = PhysFrame::SIZE as u64;
        let start = PhysFrame::SIZE;
        let end = 1usize << 32;
        let space = NativeSpace::new(DummyTables, start as u64, end as u64);
        let user = VirtRange::new(VirtAddr::new(start), end - start);
        let mut memory = LinuxMemory {
            space: &space,
            user,
            stack_growth: None,
            shared_mem: None,
            shared_files: None,
            swap: None,
            backing: NoBackingResolver,
        };
        let mut process = Process::new(Abi::X86_64, NonZeroU32::new(1).unwrap(), 0x50_0000);
        let mut call = |number: u64, arguments: [u64; 6]| -> u64 {
            let (mut thread, mut output) = (DummyThread, DummyOutput);
            let mut fut = core::pin::pin!(dispatch(
                &mut process,
                Call { number, arguments },
                &mut memory,
                &mut thread,
                &mut output,
            ));
            match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
                Poll::Ready(ControlFlow::Continue(SyscallOutcome::Return(result))) => result,
                other => panic!("unexpected syscall state: {other:?}"),
            }
        };

        let baseline = crate::memory::user_heap_stats().allocated_bytes;

        // An anonymous mapping larger than the entire 4 MiB test pool succeeds
        // and takes zero frames until touched.
        let large_len = 16 * 1024 * 1024;
        let mapped = call(
            MMAP,
            [
                0x1000_0000,
                large_len,
                PROT_RW,
                MAP_PRIVATE_ANON,
                u64::MAX,
                0,
            ],
        );
        assert_eq!(mapped, 0x1000_0000);
        assert_eq!(crate::memory::user_heap_stats().allocated_bytes, baseline);

        // Touching the first and last pages commits exactly two frames.
        space
            .resolve_fault(VirtAddr::new(mapped as usize), PageFlags::WRITE)
            .unwrap();
        space
            .resolve_fault(
                VirtAddr::new((mapped + large_len - page) as usize),
                PageFlags::READ,
            )
            .unwrap();
        assert_eq!(
            crate::memory::user_heap_stats().allocated_bytes,
            baseline + 2 * PhysFrame::SIZE
        );

        // `brk` growth takes zero frames until touched, then commits per touched page.
        let brk_start = call(BRK, [0; 6]);
        let brk_end = brk_start + 8 * page;
        assert_eq!(call(BRK, [brk_end, 0, 0, 0, 0, 0]), brk_end);
        assert_eq!(
            crate::memory::user_heap_stats().allocated_bytes,
            baseline + 2 * PhysFrame::SIZE
        );
        space
            .resolve_fault(
                VirtAddr::new((brk_start + 5 * page) as usize),
                PageFlags::WRITE,
            )
            .unwrap();
        assert_eq!(
            crate::memory::user_heap_stats().allocated_bytes,
            baseline + 3 * PhysFrame::SIZE
        );

        // `mremap` growth (beyond the entire 4 MiB pool!) keeps existing frames
        // and commits no frames for the new tail until touched.
        let small = call(MMAP, [0, 2 * page, PROT_RW, MAP_PRIVATE_ANON, u64::MAX, 0]);
        space.write(VirtAddr::new(small as usize), b"kept").unwrap();
        assert_eq!(
            crate::memory::user_heap_stats().allocated_bytes,
            baseline + 4 * PhysFrame::SIZE
        );
        let grown_len = 8 * 1024 * 1024;
        let moved = call(MREMAP, [small, 2 * page, grown_len, MREMAP_MAYMOVE, 0, 0]);
        assert!(moved >= start as u64);
        assert_eq!(
            crate::memory::user_heap_stats().allocated_bytes,
            baseline + 4 * PhysFrame::SIZE
        );
        let mut head = [0u8; 4];
        space
            .read(VirtAddr::new(moved as usize), &mut head)
            .unwrap();
        assert_eq!(&head, b"kept");
        space
            .resolve_fault(
                VirtAddr::new((moved + grown_len - page) as usize),
                PageFlags::WRITE,
            )
            .unwrap();
        assert_eq!(
            crate::memory::user_heap_stats().allocated_bytes,
            baseline + 5 * PhysFrame::SIZE
        );

        // Unmapping and shrinking the break release every committed frame.
        assert_eq!(call(MUNMAP, [mapped, large_len, 0, 0, 0, 0]), 0);
        assert_eq!(call(MUNMAP, [moved, grown_len, 0, 0, 0, 0]), 0);
        assert_eq!(call(BRK, [brk_start, 0, 0, 0, 0, 0]), brk_start);
        assert_eq!(crate::memory::user_heap_stats().allocated_bytes, baseline);
    }

    #[test]
    fn aarch64_sigreturn_trampoline_sits_above_stack_guard_and_leaves_brk_free() {
        use core::future::Future;
        use core::task::{Context, Poll, Waker};
        use helios_linux::syscall::dispatch;

        ensure_pool();
        let page = PhysFrame::SIZE;
        let start = page;
        let end = 1usize << 32;
        let user = VirtRange::new(VirtAddr::new(start), end - start);

        // x86-64 needs no kernel trampoline and keeps one guard page above the stack.
        let x86_space = NativeSpace::new(DummyTables, start as u64, end as u64);
        let (x86_top, x86_tramp) = map_sigreturn_trampoline(&x86_space, user, Abi::X86_64).unwrap();
        assert_eq!(x86_tramp, 0);
        assert_eq!(x86_top, (end - page) as u64);
        assert_eq!(
            x86_space.mapping(VirtRange::new(VirtAddr::new(end - page), page)),
            None
        );

        // AArch64 maps the RX trampoline at the very top page, keeps an unmapped
        // guard page between the stack and the trampoline, and leaves `brk`
        // growth right at `image_end` unblocked.
        let arm_space = NativeSpace::new(DummyTables, start as u64, end as u64);
        let image_end = 0x41_0000usize;
        arm_space
            .map(
                VirtRange::new(VirtAddr::new(0x40_0000), image_end - 0x40_0000),
                &[],
                PageFlags::READ | PageFlags::EXECUTE,
            )
            .unwrap();
        let (arm_top, arm_tramp) =
            map_sigreturn_trampoline(&arm_space, user, Abi::Aarch64).unwrap();
        assert_eq!(arm_tramp, (end - page) as u64);
        assert_eq!(arm_top, (end - 2 * page) as u64);
        assert_eq!(
            arm_space
                .mapping(VirtRange::new(VirtAddr::new(end - page), page))
                .map(|m| m.flags),
            Some(PageFlags::READ | PageFlags::EXECUTE)
        );
        assert_eq!(
            arm_space.mapping(VirtRange::new(VirtAddr::new(end - 2 * page), page)),
            None
        );

        let expected_code = Abi::Aarch64.sigreturn_trampoline_code().unwrap();
        let mut actual_code = vec![0u8; expected_code.len()];
        arm_space
            .read(VirtAddr::new(arm_tramp as usize), &mut actual_code)
            .unwrap();
        assert_eq!(actual_code.as_slice(), expected_code);

        // Growing `brk` directly above `image_end` must succeed without colliding.
        const AARCH64_BRK: u64 = 214;
        let mut memory = LinuxMemory {
            space: &arm_space,
            user,
            stack_growth: None,
            shared_mem: None,
            shared_files: None,
            swap: None,
            backing: NoBackingResolver,
        };
        let mut process = Process::new(Abi::Aarch64, NonZeroU32::new(1).unwrap(), image_end as u64);
        let (mut thread, mut output) = (DummyThread, DummyOutput);
        let grown = image_end as u64 + 4 * page as u64;
        let mut fut = core::pin::pin!(dispatch(
            &mut process,
            Call {
                number: AARCH64_BRK,
                arguments: [grown, 0, 0, 0, 0, 0],
            },
            &mut memory,
            &mut thread,
            &mut output,
        ));
        match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(ControlFlow::Continue(SyscallOutcome::Return(result))) => {
                assert_eq!(result, grown);
            }
            other => panic!("unexpected aarch64 brk outcome: {other:?}"),
        }
    }

    #[test]
    fn synthetic_etc_lookup_enforces_trailing_slash_and_open_flags() {
        use crate::test_support::UnsupportedStorage;
        use crate::vfs::BOOT_DEVICE;
        use crate::{
            BootFs, ContainerConfig, ContainerId, ContainerMountSpec, DirectoryAuthorityRights,
            EmbeddedBootDirectory, EmbeddedBootFs, LinuxContainer, ProcessAuthority, SharedOwner,
        };
        use core::task::{Context, Poll, Waker};
        use helios_linux::syscall::{Credentials, UtsField};

        const BOOT_IMAGE: EmbeddedBootFs =
            EmbeddedBootFs::new(&[EmbeddedBootDirectory::new("root", 0)], &[]);
        let host_ns = crate::Namespace::<UnsupportedStorage>::new(crate::MountTable::new(
            BootFs::new(BOOT_IMAGE, BOOT_DEVICE),
            4,
        ));
        let root_auth = ProcessAuthority::root();
        let container = {
            let mut fut = core::pin::pin!(LinuxContainer::create(
                ContainerId::new(core::num::NonZeroU64::new(1).unwrap()),
                &root_auth,
                &host_ns,
                ProcessAuthority::root(),
                ContainerConfig {
                    root: ContainerMountSpec {
                        source_path: String::from("/root"),
                        target_path: String::from("/"),
                        rights: DirectoryAuthorityRights::READ | DirectoryAuthorityRights::EXECUTE,
                        sharing: crate::ContainerMountSharing::Shared,
                    },
                    mounts: Vec::new(),
                    shared_owner: SharedOwner { uid: 0, gid: 0 },
                    credentials: Credentials::root(),
                    hostname: UtsField::from_bytes(b"helios-test").unwrap(),
                    domainname: UtsField::from_bytes(b"").unwrap(),
                    socket_bridges: Vec::new(),
                },
            ));
            match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
                Poll::Ready(Ok(container)) => container,
                Poll::Ready(Err(err)) => panic!("container create failed: {err:?}"),
                Poll::Pending => panic!("container create unexpectedly pending"),
            }
        };

        let servers = [crate::NetworkIpAddress::Ipv4(crate::Ipv4Address::new([
            10, 0, 2, 3,
        ]))];
        let base_req = OpenRequest {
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
            mode: 0o644,
            umask: 0,
        };

        // Trailing slash on a synthetic regular file must fail with NotDirectory.
        assert_eq!(
            synthetic_etc_open(&container, "/", "/etc/hosts/", &servers, base_req).err(),
            Some(FsError::NotDirectory)
        );
        assert_eq!(
            synthetic_etc_stat_lookup(&container, "/", "/etc/hosts/", &servers).err(),
            Some(FsError::NotDirectory)
        );
        assert_eq!(
            synthetic_etc_stat_lookup(&container, "/", "/etc/resolv.conf/", &servers).err(),
            Some(FsError::NotDirectory)
        );
        assert_eq!(
            synthetic_etc_access_lookup(
                &container,
                "/",
                "/etc/hosts/",
                &servers,
                AccessCheck {
                    read: false,
                    write: false,
                    exec: false,
                    follow: true,
                    use_effective: false,
                },
            )
            .err(),
            Some(FsError::NotDirectory)
        );

        // O_CREAT | O_EXCL on an existing synthetic file must return Exists (EEXIST).
        assert_eq!(
            synthetic_etc_open(
                &container,
                "/",
                "/etc/hosts",
                &servers,
                OpenRequest {
                    create: true,
                    exclusive: true,
                    ..base_req
                },
            )
            .err(),
            Some(FsError::Exists)
        );

        // O_CREAT | O_RDONLY (without exclusive/write/truncate) opens the existing file read-only.
        let desc = synthetic_etc_open(
            &container,
            "/",
            "/etc/hosts",
            &servers,
            OpenRequest {
                create: true,
                ..base_req
            },
        )
        .expect("O_CREAT | O_RDONLY on existing synthetic /etc/hosts must succeed");
        assert_eq!(desc.path, "/etc/hosts");
        assert!(desc.flags.contains(FsDescriptorFlags::READ));

        // O_WRONLY / O_TRUNC still return ReadOnly (EROFS).
        assert_eq!(
            synthetic_etc_open(
                &container,
                "/",
                "/etc/hosts",
                &servers,
                OpenRequest {
                    write: true,
                    ..base_req
                },
            )
            .err(),
            Some(FsError::ReadOnly)
        );

        // `..` path traversal must not resolve to synthetic /etc files.
        assert_eq!(
            synthetic_etc_open(
                &container,
                "/",
                "/nonexistent/../etc/hosts",
                &servers,
                base_req,
            )
            .err(),
            Some(FsError::NoEntry)
        );
    }

    fn build_test_elf(abi: Abi, e_type: u16, base: u64, interp: Option<&[u8]>) -> Vec<u8> {
        let mut bytes = alloc::vec![0u8; 2 * PhysFrame::SIZE];
        bytes[0x1000..0x1008].copy_from_slice(b"ELF_CODE");
        let mut phdrs: Vec<[u8; 56]> = Vec::new();
        let push = |phdrs: &mut Vec<[u8; 56]>,
                    p_type: u32,
                    p_flags: u32,
                    p_offset: u64,
                    p_vaddr: u64,
                    p_filesz: u64,
                    p_memsz: u64,
                    p_align: u64| {
            let mut h = [0u8; 56];
            h[0..4].copy_from_slice(&p_type.to_le_bytes());
            h[4..8].copy_from_slice(&p_flags.to_le_bytes());
            h[8..16].copy_from_slice(&p_offset.to_le_bytes());
            h[16..24].copy_from_slice(&p_vaddr.to_le_bytes());
            h[24..32].copy_from_slice(&p_vaddr.to_le_bytes());
            h[32..40].copy_from_slice(&p_filesz.to_le_bytes());
            h[40..48].copy_from_slice(&p_memsz.to_le_bytes());
            h[48..56].copy_from_slice(&p_align.to_le_bytes());
            phdrs.push(h);
        };
        if let Some(path) = interp {
            let off = 0x300u64;
            bytes[off as usize..off as usize + path.len()].copy_from_slice(path);
            push(
                &mut phdrs,
                3, /* PT_INTERP */
                4,
                off,
                base + off,
                path.len() as u64,
                path.len() as u64,
                1,
            );
        }
        push(&mut phdrs, 1, 4, 0, base, 0x500, 0x500, 4096);
        push(&mut phdrs, 1, 5, 0x1000, base + 0x1000, 0x200, 0x200, 4096);
        push(
            &mut phdrs,
            2, /* PT_DYNAMIC */
            4,
            0x400,
            base + 0x400,
            0x40,
            0x40,
            8,
        );

        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..18].copy_from_slice(&e_type.to_le_bytes());
        bytes[18..20].copy_from_slice(&abi.elf_machine().to_le_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&(base + 0x1000).to_le_bytes());
        bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
        for (i, h) in phdrs.iter().enumerate() {
            let off = 64 + i * 56;
            bytes[off..off + 56].copy_from_slice(h);
        }
        bytes
    }

    struct NativeTestContext {
        entry: VirtAddr,
        stack: VirtAddr,
    }

    // SAFETY: host unit test context never enters hardware user mode.
    unsafe impl UserContext for NativeTestContext {
        type Space = NativeSpace<DummyTables>;
        fn register(&self, _: helios_hal::hv::RegisterId) -> Result<u64, NativeError> {
            Ok(0)
        }
        fn set_register(
            &mut self,
            _: helios_hal::hv::RegisterId,
            _: u64,
        ) -> Result<(), NativeError> {
            Ok(())
        }
        fn thread_pointer(&self) -> VirtAddr {
            VirtAddr::new(PhysFrame::SIZE)
        }
        fn set_thread_pointer(&mut self, _: VirtAddr) -> Result<(), NativeError> {
            Ok(())
        }
        fn extended_state(&self) -> helios_hal::native::ExtendedState {
            helios_hal::native::ExtendedState::X86Xsave(alloc::vec![0; 576])
        }
        fn set_extended_state(
            &mut self,
            _: &helios_hal::native::ExtendedState,
        ) -> Result<(), NativeError> {
            Ok(())
        }
        fn try_clone(&self) -> Result<Self, NativeError> {
            Ok(Self {
                entry: self.entry,
                stack: self.stack,
            })
        }
        fn resume(&mut self, _: &Self::Space) -> Stop {
            Stop::Interrupted
        }
    }

    #[derive(Clone)]
    struct NativeTestCpu {
        isa: helios_hal::native::InstructionSet,
        user_end: usize,
    }

    impl NativeExecution for NativeTestCpu {
        type Space = NativeSpace<DummyTables>;
        type Context = NativeTestContext;
        fn instruction_set(&self) -> helios_hal::native::InstructionSet {
            self.isa
        }
        fn user_range(&self) -> VirtRange {
            VirtRange::new(
                VirtAddr::new(PhysFrame::SIZE),
                self.user_end - PhysFrame::SIZE,
            )
        }
        fn create_space(&self) -> Result<Self::Space, NativeError> {
            Ok(NativeSpace::new(
                DummyTables,
                PhysFrame::SIZE as u64,
                self.user_end as u64,
            ))
        }
        fn create_context(
            &self,
            entry: VirtAddr,
            stack: VirtAddr,
        ) -> Result<Self::Context, NativeError> {
            Ok(NativeTestContext { entry, stack })
        }
    }

    impl Cpu for NativeTestCpu {
        type Hypervisor = core::convert::Infallible;
        type Native = Self;
        const TIMER_INTERRUPT: helios_hal::cpu::TimerInterrupt =
            helios_hal::cpu::TimerInterrupt::Deadline;
        fn native(&self) -> Result<&Self::Native, NativeUnavailable> {
            Ok(self)
        }
        fn has_lazy_commit_virtual_memory(&self) -> bool {
            true
        }
        fn processor_count(&self) -> usize {
            1
        }
        fn bootstrap_processor(&self) -> helios_hal::cpu::ProcessorId {
            helios_hal::cpu::ProcessorId::new(0)
        }
        fn park_current(&self, _masked: helios_hal::critical_section::LocalInterruptsMasked) {}
        type WakeOnlyMask = ();
        fn mask_to_wake_only(&self) {}
        fn park_wake_only(&self, _: &core::sync::atomic::AtomicU8, _: u8) {}
        fn start_processor(&self, _: helios_hal::cpu::ProcessorId) {}
        fn wake_processor(&self, _: helios_hal::cpu::ProcessorId) {}
        fn stop_current(&self) {}
        fn restart_processor(&self, _: helios_hal::cpu::ProcessorId) {}
        fn now(&self) -> helios_hal::cpu::Instant {
            helios_hal::cpu::Instant::new(0)
        }
        fn timebase(&self) -> helios_hal::cpu::Timebase {
            helios_hal::cpu::Timebase::new(1_000_000_000)
        }
        fn set_deadline(&self, _: helios_hal::cpu::Instant) {}
        fn publish_executable(&self, _: *const u8, _: usize) {}
        fn unpublish_executable(&self, _: *const u8, _: usize) {}
        fn native_feature_probe(&self) -> Option<fn(&str) -> Option<bool>> {
            None
        }
        fn fill_entropy(
            &self,
            buffer: &mut [u8],
        ) -> Result<helios_hal::entropy::EntropyQuality, helios_hal::entropy::EntropyUnavailable>
        {
            buffer.fill(0x42);
            Ok(helios_hal::entropy::EntropyQuality::Cryptographic)
        }
        fn shutdown(&self) -> ! {
            unreachable!()
        }
        fn reboot(&self) -> ! {
            unreachable!()
        }
    }

    fn poll_ready<T>(fut: impl core::future::Future<Output = T>) -> T {
        use core::task::{Context, Poll, Waker};
        let mut fut = core::pin::pin!(fut);
        match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("test future unexpectedly pending"),
        }
    }

    #[test]
    fn file_backed_mmap_cow_across_fork_and_user_memory_pool_accounting() {
        use helios_linux::syscall::dispatch;

        #[derive(Clone)]
        struct TestFile {
            bytes: Bytes,
            access: FileAccess,
        }
        struct TestRes;
        impl Resources for TestRes {
            type File = TestFile;
            type Network = helios_unix::NoNetwork;
            type Data = u64;
            type Inotify = helios_unix::NoInotify;
        }
        struct TestThread;
        impl Thread<TestRes> for TestThread {
            fn thread_pointer(&self) -> u64 {
                0
            }
            fn set_thread_pointer(&mut self, _: u64) -> Result<(), Denied> {
                Err(Denied)
            }
            fn spawn_thread(
                &mut self,
                _: Process<TestRes>,
                _: SpawnedThread,
            ) -> Result<(), SpawnError> {
                unreachable!()
            }
        }
        struct TestHost {
            file: TestFile,
        }
        impl syscall::Network<helios_unix::NoNetwork> for TestHost {
            fn to_ip(&self, a: core::convert::Infallible) -> syscall::IpAddr {
                match a {}
            }
            fn encode_ip(&self, _: syscall::IpAddr) -> core::convert::Infallible {
                unreachable!()
            }
        }
        impl Stdio for TestHost {
            async fn write(&mut self, _: Stream, _: &[u8]) -> Result<usize, WriteError> {
                Err(WriteError::Io)
            }
            async fn read_input(&mut self, _: usize) -> Result<Bytes, Denied> {
                Err(Denied)
            }
        }
        impl syscall::Clock for TestHost {
            fn now_nanos(&self) -> u64 {
                0
            }
            async fn sleep_until(&self, _: u64) {}
        }
        impl System for TestHost {
            fn realtime_nanos(&self) -> u64 {
                0
            }
            fn set_realtime_nanos(&mut self, _: u64) -> Result<(), Denied> {
                Err(Denied)
            }
            fn cpu_nanos(&self) -> u64 {
                0
            }
            fn fill_random(&mut self, _: &mut [u8]) {}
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
        impl Tty for TestHost {}
        impl Drm<TestRes> for TestHost {}
        impl syscall::UnixBridge<TestRes> for TestHost {}
        impl Filesystem<TestRes> for TestHost {
            fn file_access(&self, file: &TestFile) -> FileAccess {
                file.access
            }
            fn can_exec_file(&self, _: &TestFile) -> bool {
                true
            }
            fn same_file(&self, _: &TestFile, _: &TestFile) -> bool {
                true
            }
            async fn open(
                &mut self,
                _: Option<&TestFile>,
                _: &str,
                _: &str,
                _: OpenRequest,
                _: &syscall::Credentials,
            ) -> Result<TestFile, syscall::FsOpError> {
                Ok(self.file.clone())
            }
            async fn stat_file(&self, file: &TestFile) -> Result<FileStat, syscall::FsOpError> {
                Ok(FileStat {
                    dev: 1,
                    ino: 1,
                    kind: NodeKind::File,
                    permissions: 0o644,
                    nlink: 1,
                    uid: 0,
                    gid: 0,
                    rdev: 0,
                    size: file.bytes.len() as u64,
                    access_nanos: 0,
                    modified_nanos: 0,
                    status_nanos: 0,
                })
            }
            async fn read_at(
                &self,
                file: &TestFile,
                offset: u64,
                max_bytes: usize,
            ) -> Result<Bytes, syscall::FsOpError> {
                let start = (offset as usize).min(file.bytes.len());
                let end = start.saturating_add(max_bytes).min(file.bytes.len());
                Ok(file.bytes.slice(start..end))
            }
        }

        ensure_pool();
        let page = PhysFrame::SIZE as u64;
        let start = PhysFrame::SIZE;
        let end = 1usize << 32;
        let space = NativeSpace::new(DummyTables, start as u64, end as u64);
        let user = VirtRange::new(VirtAddr::new(start), end - start);
        let baseline = crate::memory::user_heap_stats().allocated_bytes;

        // Open a 500-byte regular file via descriptors slot 3.
        let mut payload = alloc::vec![0u8; 500];
        payload[..16].copy_from_slice(b"FILE-MMAP-COW!!!");
        let file = TestFile {
            bytes: Bytes::from(payload),
            access: FileAccess::ReadOnly,
        };
        let mut descs = syscall::standard_streams::<TestRes>();
        let fd = descs
            .insert_entry(helios_unix::FileDescriptorEntry::new(
                helios_unix::FileDescriptor::File(helios_unix::OpenFile::new(file.clone())),
                false,
            ))
            .expect("insert fd") as u64;

        let mut process = Process::with_descriptors(
            Abi::X86_64,
            NonZeroU32::new(1).unwrap(),
            0x50_0000,
            descs,
            Start::default(),
        );
        let mut host = TestHost { file };
        let mut memory = LinuxMemory {
            space: &space,
            user,
            stack_growth: None,
            shared_mem: None,
            shared_files: None,
            swap: None,
            backing: NoBackingResolver,
        };
        let mut call = |number: u64,
                        arguments: [u64; 6],
                        memory: &mut LinuxMemory<'_, NativeSpace<DummyTables>>|
         -> u64 {
            let mut thread = TestThread;
            match poll_ready(dispatch(
                &mut process,
                Call { number, arguments },
                memory,
                &mut thread,
                &mut host,
            )) {
                ControlFlow::Continue(SyscallOutcome::Return(v)) => v,
                other => panic!("unexpected syscall outcome: {other:?}"),
            }
        };

        const SYS_MMAP: u64 = 9;
        const PROT_READ: u64 = 1;
        const PROT_RW: u64 = 3;
        const MAP_SHARED: u64 = 0x01;
        const MAP_PRIVATE: u64 = 0x02;
        const MAP_FIXED: u64 = 0x10;
        const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;

        // Map 3 pages of a 500-byte file MAP_PRIVATE | PROT_RW:
        // only page 0 commits a frame from UserMemoryPool; pages 1..2 stay uncommitted zero-tail!
        let priv_addr = call(
            SYS_MMAP,
            [0x100_0000, 3 * page, PROT_RW, MAP_PRIVATE, fd, 0],
            &mut memory,
        );
        assert_eq!(priv_addr, 0x100_0000);
        assert_eq!(
            crate::memory::user_heap_stats().allocated_bytes,
            baseline + PhysFrame::SIZE
        );

        // Read-only MAP_SHARED commits 1 frame and enforces read-only permissions.
        let ro_shared = call(
            SYS_MMAP,
            [
                0x200_0000,
                2 * page,
                PROT_READ,
                MAP_SHARED | MAP_FIXED_NOREPLACE,
                fd,
                0,
            ],
            &mut memory,
        );
        assert_eq!(ro_shared, 0x200_0000);
        assert_eq!(
            crate::memory::user_heap_stats().allocated_bytes,
            baseline + 2 * PhysFrame::SIZE
        );
        assert!(
            space
                .check_writable(VirtAddr::new(ro_shared as usize), 1)
                .is_err()
        );

        // MAP_FIXED_NOREPLACE collides -> -EEXIST (17), MAP_FIXED replaces cleanly.
        assert_eq!(
            call(
                SYS_MMAP,
                [
                    ro_shared,
                    page,
                    PROT_READ,
                    MAP_PRIVATE | MAP_FIXED_NOREPLACE,
                    fd,
                    0
                ],
                &mut memory,
            ),
            17u64.wrapping_neg()
        );
        assert_eq!(
            call(
                SYS_MMAP,
                [ro_shared, page, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, 0],
                &mut memory,
            ),
            ro_shared
        );

        // Fork (`clone_cow`): 0 additional frames in UserMemoryPool; both spaces share page 0.
        let child_space = space.clone_cow().unwrap();
        assert_eq!(
            crate::memory::user_heap_stats().allocated_bytes,
            baseline + 2 * PhysFrame::SIZE
        );
        assert!(space.is_page_shared(VirtAddr::new(priv_addr as usize)));
        assert!(child_space.is_page_shared(VirtAddr::new(priv_addr as usize)));

        // Child write breaks CoW (+1 frame in UserMemoryPool); parent retains original bytes & zero-tail.
        child_space
            .write(VirtAddr::new(priv_addr as usize), b"CHILD-MUTATED!!!")
            .unwrap();
        assert_eq!(
            crate::memory::user_heap_stats().allocated_bytes,
            baseline + 3 * PhysFrame::SIZE
        );
        let mut parent_buf = [0xffu8; 32];
        let mut child_buf = [0xffu8; 32];
        let mut eof_tail = [0xffu8; 32];
        space
            .read(VirtAddr::new(priv_addr as usize), &mut parent_buf)
            .unwrap();
        child_space
            .read(VirtAddr::new(priv_addr as usize), &mut child_buf)
            .unwrap();
        space
            .read(VirtAddr::new((priv_addr + 500) as usize), &mut eof_tail)
            .unwrap();
        assert_eq!(&parent_buf[..16], b"FILE-MMAP-COW!!!");
        assert_eq!(&child_buf[..16], b"CHILD-MUTATED!!!");
        assert!(eof_tail.iter().all(|&b| b == 0));

        drop(child_space);
        drop(space);
        assert_eq!(crate::memory::user_heap_stats().allocated_bytes, baseline);
    }

    #[test]
    fn dynamic_elf_loading_and_interpreter_confinement_for_x86_64_and_aarch64() {
        use crate::test_support::UnsupportedStorage;
        use crate::vfs::BOOT_DEVICE;
        use crate::{
            BootFs, ContainerConfig, ContainerId, ContainerMountSharing, ContainerMountSpec,
            DirectoryAuthorityRights, EmbeddedBootDirectory, EmbeddedBootFile, EmbeddedBootFs,
            LinuxContainer, ProcessAuthority, SharedOwner,
        };
        use helios_linux::syscall::{Credentials, UtsField};

        ensure_pool();
        let entropy = crate::RootEntropy::from_platform(
            &crate::test_support::TestCpu::with_entropy(0x42),
            None,
            None,
            crate::MachineGeneration::new(None),
        )
        .expect("root entropy");

        for (abi, isa, user_end) in [
            (
                Abi::X86_64,
                helios_hal::native::InstructionSet::X86_64,
                1usize << 32,
            ),
            (
                Abi::Aarch64,
                helios_hal::native::InstructionSet::Aarch64,
                1usize << 32,
            ),
        ] {
            let cpu = NativeTestCpu { isa, user_end };
            let interp_elf: &'static [u8] =
                Box::leak(build_test_elf(abi, 3, 0, None).into_boxed_slice());
            let bad_recursive: &'static [u8] =
                Box::leak(build_test_elf(abi, 3, 0, Some(b"/lib/ld.so\0")).into_boxed_slice());
            let pie_main: &'static [u8] =
                Box::leak(build_test_elf(abi, 3, 0, Some(b"/lib/ld.so\0")).into_boxed_slice());
            let pie_escape: &'static [u8] = Box::leak(
                build_test_elf(abi, 3, 0, Some(b"/../../../lib/ld.so\0")).into_boxed_slice(),
            );
            let pie_missing: &'static [u8] =
                Box::leak(build_test_elf(abi, 3, 0, Some(b"/lib/missing.so\0")).into_boxed_slice());
            let pie_recursive: &'static [u8] = Box::leak(
                build_test_elf(abi, 3, 0, Some(b"/lib/bad_interp.so\0")).into_boxed_slice(),
            );
            let pie_noexec: &'static [u8] =
                Box::leak(build_test_elf(abi, 3, 0, Some(b"/noexec/ld.so\0")).into_boxed_slice());
            let pie_noread: &'static [u8] =
                Box::leak(build_test_elf(abi, 3, 0, Some(b"/noread/ld.so\0")).into_boxed_slice());

            let dirs: &'static [EmbeddedBootDirectory] = Box::leak(
                alloc::vec![
                    EmbeddedBootDirectory::new("root", 0),
                    EmbeddedBootDirectory::new("root/bin", 0),
                    EmbeddedBootDirectory::new("root/lib", 0),
                    EmbeddedBootDirectory::new("root/noexec", 0),
                    EmbeddedBootDirectory::new("root/noread", 0),
                    EmbeddedBootDirectory::new("noexec_src", 0),
                    EmbeddedBootDirectory::new("noread_src", 0),
                ]
                .into_boxed_slice(),
            );
            let entries: &'static [EmbeddedBootFile] = Box::leak(
                alloc::vec![
                    EmbeddedBootFile::new("root/lib/ld.so", interp_elf, 0),
                    EmbeddedBootFile::new("root/lib/bad_interp.so", bad_recursive, 0),
                    EmbeddedBootFile::new("root/bin/pie", pie_main, 0),
                    EmbeddedBootFile::new("noexec_src/ld.so", interp_elf, 0),
                    EmbeddedBootFile::new("noread_src/ld.so", interp_elf, 0),
                ]
                .into_boxed_slice(),
            );
            let boot_fs = BootFs::new(EmbeddedBootFs::new(dirs, entries), BOOT_DEVICE);
            let host_ns =
                crate::Namespace::<UnsupportedStorage>::new(crate::MountTable::new(boot_fs, 8));
            let root_auth = ProcessAuthority::root();
            let container = poll_ready(LinuxContainer::create(
                ContainerId::new(core::num::NonZeroU64::new(1).unwrap()),
                &root_auth,
                &host_ns,
                ProcessAuthority::root(),
                ContainerConfig {
                    root: ContainerMountSpec {
                        source_path: String::from("/root"),
                        target_path: String::from("/"),
                        rights: DirectoryAuthorityRights::READ | DirectoryAuthorityRights::EXECUTE,
                        sharing: ContainerMountSharing::Shared,
                    },
                    mounts: alloc::vec![
                        ContainerMountSpec {
                            source_path: String::from("/noexec_src"),
                            target_path: String::from("/noexec"),
                            rights: DirectoryAuthorityRights::READ,
                            sharing: ContainerMountSharing::Shared,
                        },
                        ContainerMountSpec {
                            source_path: String::from("/noread_src"),
                            target_path: String::from("/noread"),
                            rights: DirectoryAuthorityRights::EXECUTE,
                            sharing: ContainerMountSharing::Shared,
                        },
                    ],
                    shared_owner: SharedOwner { uid: 0, gid: 0 },
                    credentials: Credentials::root(),
                    hostname: UtsField::from_bytes(b"helios-elf").unwrap(),
                    domainname: UtsField::from_bytes(b"").unwrap(),
                    socket_bridges: Vec::new(),
                },
            ))
            .expect("create container");

            let creds = Credentials::root();

            // 1. Valid ET_DYN + PT_INTERP loads and maps at non-overlapping bases with complete auxv.
            let loaded = poll_ready(LinuxExecutable::load_in_container(
                &cpu,
                &container,
                "/",
                Bytes::from_static(pie_main),
                Some(String::from("/bin/pie")),
                &creds,
            ))
            .expect("load dynamic PIE");
            let mapped = poll_ready(map_linux_image(
                &cpu,
                &entropy,
                container.filesystem(),
                &loaded,
                &[String::from("custom-argv0")],
                &[String::from("PATH=/bin")],
                &creds,
                false,
            ))
            .expect("map dynamic PIE");

            // Parse auxv directly out of the mapped NativeSpace stack.
            let read_u64 = |addr: u64| {
                let mut raw = [0u8; 8];
                mapped
                    .space
                    .read(VirtAddr::new(addr as usize), &mut raw)
                    .unwrap();
                u64::from_le_bytes(raw)
            };
            let mut cursor = mapped.context.stack.raw() as u64;
            let argc = read_u64(cursor);
            assert_eq!(argc, 1);
            cursor += 8 + (argc + 1) * 8;
            while read_u64(cursor) != 0 {
                cursor += 8;
            }
            cursor += 8;
            let mut auxv = alloc::collections::BTreeMap::new();
            loop {
                let tag = read_u64(cursor);
                let val = read_u64(cursor + 8);
                cursor += 16;
                if tag == 0 {
                    break;
                }
                auxv.insert(tag, val);
            }
            let at_phdr = *auxv.get(&3).expect("AT_PHDR");
            let at_phent = *auxv.get(&4).expect("AT_PHENT");
            let at_phnum = *auxv.get(&5).expect("AT_PHNUM");
            let at_base = *auxv.get(&7).expect("AT_BASE");
            let at_flags = *auxv.get(&8).expect("AT_FLAGS");
            let at_entry = *auxv.get(&9).expect("AT_ENTRY");
            let at_execfn = *auxv.get(&31).expect("AT_EXECFN");

            assert_eq!(at_phent, 56);
            assert_eq!(at_phnum, 4);
            assert_eq!(at_flags, 0);
            assert_ne!(at_base, 0);
            assert_ne!(at_entry, mapped.context.entry.raw() as u64);
            // Context entry is the interpreter's entry (at_base + 0x1000).
            assert_eq!(mapped.context.entry.raw() as u64, at_base + 0x1000);
            // Program headers at AT_PHDR match the main ELF's program headers.
            let mut phdr_bytes = [0u8; 56];
            mapped
                .space
                .read(VirtAddr::new(at_phdr as usize), &mut phdr_bytes)
                .unwrap();
            assert_eq!(&phdr_bytes, &pie_main[64..120]);
            // Interpreter segment is demand-paged (uncommitted until touched);
            // resolve page 0 through FilePageCache and verify the ELF magic.
            assert_eq!(
                mapped
                    .space
                    .resolve_fault(VirtAddr::new(at_base as usize), PageFlags::READ),
                Err(NativeError::BackingFault)
            );
            let interp_vma = mapped
                .initial_vmas
                .iter()
                .find(|v| at_base >= v.start && at_base < v.start + v.len)
                .expect("demand-paged interpreter VMA registered");
            let interp_shared_mem = spin::Mutex::new(SharedMemoryTable::new());
            poll_ready(resolve_backing_page_in_container(
                &*mapped.space,
                &interp_shared_mem,
                &container,
                container.filesystem(),
                &[],
                syscall::VmaBacking::File(syscall::FileVmaLookup {
                    start: interp_vma.start,
                    len: interp_vma.len,
                    file: interp_vma.file.clone(),
                    file_offset: interp_vma.file_offset,
                    file_limit: interp_vma.file_limit,
                    is_shared: false,
                    may_write: true,
                    shared_object: 0,
                }),
                VirtAddr::new(at_base as usize),
                false,
            ))
            .expect("fault in demand-paged interpreter page");
            let mut interp_magic = [0u8; 4];
            mapped
                .space
                .read(VirtAddr::new(at_base as usize), &mut interp_magic)
                .unwrap();
            assert_eq!(&interp_magic, b"\x7fELF");
            // AT_EXECFN carries the executed binary path (not argv[0]).
            let mut execfn_bytes = [0u8; 8];
            mapped
                .space
                .read(VirtAddr::new(at_execfn as usize), &mut execfn_bytes)
                .unwrap();
            assert_eq!(&execfn_bytes, b"/bin/pie");
            // program_break sits below interpreter so brk growth succeeds.
            assert!(mapped.program_break < at_base);
            // `mapped.auxv` matches the binary auxiliary vector placed on the initial stack.
            assert_eq!(mapped.auxv.len(), 15 * 16);
            for (idx, chunk) in mapped.auxv.as_chunks::<16>().0.iter().enumerate() {
                let tag = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                let val = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
                if idx + 1 == 15 {
                    assert_eq!((tag, val), (0, 0));
                } else {
                    assert_eq!(auxv.get(&tag), Some(&val));
                }
            }

            // 2. `..` traversal in PT_INTERP stays confined to container root.
            poll_ready(LinuxExecutable::load_in_container(
                &cpu,
                &container,
                "/",
                Bytes::from_static(pie_escape),
                Some(String::from("/bin/pie_escape")),
                &creds,
            ))
            .expect("clamped container-relative PT_INTERP resolves inside root");

            // 3. Missing interpreter -> NotFound.
            let missing_err = poll_ready(LinuxExecutable::load_in_container(
                &cpu,
                &container,
                "/",
                Bytes::from_static(pie_missing),
                None,
                &creds,
            ))
            .err()
            .expect("missing interpreter fails");
            assert_eq!(missing_err.kind, ProgramExecErrorKind::NotFound);

            // 4. Interpreter on READ-only (no EXECUTE) mount -> PermissionDenied.
            let noexec_err = poll_ready(LinuxExecutable::load_in_container(
                &cpu,
                &container,
                "/",
                Bytes::from_static(pie_noexec),
                None,
                &creds,
            ))
            .err()
            .expect("noexec interpreter fails");
            assert_eq!(noexec_err.kind, ProgramExecErrorKind::PermissionDenied);

            // 5. Interpreter on EXECUTE-only (no READ) mount -> PermissionDenied.
            let noread_err = poll_ready(LinuxExecutable::load_in_container(
                &cpu,
                &container,
                "/",
                Bytes::from_static(pie_noread),
                None,
                &creds,
            ))
            .err()
            .expect("noread interpreter fails");
            assert_eq!(noread_err.kind, ProgramExecErrorKind::PermissionDenied);

            // 6. Recursive PT_INTERP inside interpreter -> InvalidBinary(Interpreter).
            let rec_err = poll_ready(LinuxExecutable::load_in_container(
                &cpu,
                &container,
                "/",
                Bytes::from_static(pie_recursive),
                None,
                &creds,
            ))
            .err()
            .expect("recursive interpreter fails");
            assert_eq!(rec_err.kind, ProgramExecErrorKind::InvalidBinary);
            assert_eq!(
                rec_err.detail,
                ProgramExecErrorDetail::LinuxImageInvalid(crate::LinuxImageRefusal::Interpreter)
            );
        }
    }

    #[test]
    fn map_shared_coherence_vm_mayexec_madvise_and_sigbus_beyond_eof() {
        use core::future::Future;
        use core::task::{Context, Poll, Waker};
        use helios_linux::syscall::{
            Clock, Denied, FileAccess, FileStat, Filesystem, MemoryTotals, OpenRequest, Process,
            Resources, Start, Stdio, Stream, SyscallOutcome, System, Thread, Tty, WriteError,
            dispatch,
        };

        fn poll_ready<F: Future>(future: F) -> F::Output {
            let mut fut = core::pin::pin!(future);
            match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
                Poll::Ready(v) => v,
                Poll::Pending => panic!("in-memory test future unexpectedly yielded"),
            }
        }

        #[derive(Clone)]
        struct SharedTestFile {
            ino: u64,
            data: Arc<spin::Mutex<Vec<u8>>>,
            access: FileAccess,
            exec_allowed: bool,
            shared_files: Arc<crate::linux_container::SharedFileCache>,
        }
        struct SharedTestRes;
        impl Resources for SharedTestRes {
            type File = SharedTestFile;
            type Network = helios_unix::NoNetwork;
            type Data = u64;
            type Inotify = helios_unix::NoInotify;
        }
        struct SharedTestThread;
        impl Thread<SharedTestRes> for SharedTestThread {
            fn thread_pointer(&self) -> u64 {
                0
            }
            fn set_thread_pointer(&mut self, _: u64) -> Result<(), Denied> {
                Err(Denied)
            }
            fn spawn_thread(
                &mut self,
                _: Process<SharedTestRes>,
                _: syscall::SpawnedThread,
            ) -> Result<(), syscall::SpawnError> {
                unreachable!()
            }
        }
        struct SharedTestHost;
        impl syscall::Network<helios_unix::NoNetwork> for SharedTestHost {
            fn to_ip(&self, a: core::convert::Infallible) -> syscall::IpAddr {
                match a {}
            }
            fn encode_ip(&self, _: syscall::IpAddr) -> core::convert::Infallible {
                unreachable!()
            }
        }
        impl Stdio for SharedTestHost {
            async fn write(&mut self, _: Stream, bytes: &[u8]) -> Result<usize, WriteError> {
                Ok(bytes.len())
            }
            async fn read_input(&mut self, _: usize) -> Result<Bytes, Denied> {
                Err(Denied)
            }
        }
        impl Clock for SharedTestHost {
            fn now_nanos(&self) -> u64 {
                0
            }
            async fn sleep_until(&self, _: u64) {}
        }
        impl System for SharedTestHost {
            fn realtime_nanos(&self) -> u64 {
                0
            }
            fn set_realtime_nanos(&mut self, _: u64) -> Result<(), Denied> {
                Err(Denied)
            }
            fn cpu_nanos(&self) -> u64 {
                0
            }
            fn fill_random(&mut self, _: &mut [u8]) {}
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
        impl Tty for SharedTestHost {}
        impl Drm<SharedTestRes> for SharedTestHost {}
        impl syscall::UnixBridge<SharedTestRes> for SharedTestHost {}
        impl Filesystem<SharedTestRes> for SharedTestHost {
            fn file_access(&self, file: &SharedTestFile) -> FileAccess {
                file.access
            }
            fn can_exec_file(&self, file: &SharedTestFile) -> bool {
                file.exec_allowed
            }
            fn same_file(&self, a: &SharedTestFile, b: &SharedTestFile) -> bool {
                a.ino == b.ino
            }
            async fn stat_file(
                &self,
                file: &SharedTestFile,
            ) -> Result<FileStat, syscall::FsOpError> {
                Ok(FileStat {
                    dev: 7,
                    ino: file.ino,
                    kind: NodeKind::File,
                    permissions: if file.exec_allowed { 0o755 } else { 0o644 },
                    nlink: 1,
                    uid: 0,
                    gid: 0,
                    rdev: 0,
                    size: file.data.lock().len() as u64,
                    access_nanos: 0,
                    modified_nanos: 0,
                    status_nanos: 0,
                })
            }
            async fn read_at(
                &self,
                file: &SharedTestFile,
                offset: u64,
                max_bytes: usize,
            ) -> Result<Bytes, syscall::FsOpError> {
                let guard = file.data.lock();
                let start = (offset as usize).min(guard.len());
                let end = start.saturating_add(max_bytes).min(guard.len());
                let mut out = guard[start..end].to_vec();
                drop(guard);
                file.shared_files
                    .overlay_file_read(7, file.ino, offset, &mut out);
                Ok(Bytes::from(out))
            }
            async fn write_at(
                &mut self,
                file: &SharedTestFile,
                position: helios_hal::fs::WritePosition,
                bytes: &[u8],
                _: &syscall::Credentials,
            ) -> Result<helios_hal::fs::Landed, syscall::FsOpError> {
                let mut guard = file.data.lock();
                let at = match position {
                    helios_hal::fs::WritePosition::At(off) => off as usize,
                    helios_hal::fs::WritePosition::End => guard.len(),
                };
                if at + bytes.len() > guard.len() {
                    guard.resize(at + bytes.len(), 0);
                }
                guard[at..at + bytes.len()].copy_from_slice(bytes);
                drop(guard);
                file.shared_files
                    .apply_file_write(7, file.ino, at as u64, bytes);
                Ok(helios_hal::fs::Landed {
                    offset: at as u64,
                    len: bytes.len(),
                })
            }
            async fn sync(&self, _: &SharedTestFile, _: bool) -> Result<(), syscall::FsOpError> {
                Ok(())
            }
            async fn open(
                &mut self,
                _: Option<&SharedTestFile>,
                _: &str,
                _: &str,
                _: OpenRequest,
                _: &syscall::Credentials,
            ) -> Result<SharedTestFile, syscall::FsOpError> {
                Err(syscall::FsOpError::Fs(helios_hal::fs::FsError::NoEntry))
            }
        }

        ensure_pool();
        let page = PhysFrame::SIZE as u64;
        let start = PhysFrame::SIZE;
        let end = 1usize << 32;
        let space = NativeSpace::new(DummyTables, start as u64, end as u64);
        let user = VirtRange::new(VirtAddr::new(start), end - start);
        let shared_mem = spin::Mutex::new(SharedMemoryTable::new());
        let shared_files = Arc::new(crate::linux_container::SharedFileCache::new());

        let backing = Arc::new(spin::Mutex::new(b"AAAA----BBBB----CCCC".to_vec()));
        let rw_file = SharedTestFile {
            ino: 101,
            data: backing.clone(),
            access: FileAccess::ReadWrite,
            exec_allowed: false,
            shared_files: shared_files.clone(),
        };
        let mut descs = syscall::standard_streams::<SharedTestRes>();
        let fd = descs
            .insert_entry(helios_unix::FileDescriptorEntry::new(
                helios_unix::FileDescriptor::File(helios_unix::OpenFile::new(rw_file.clone())),
                false,
            ))
            .expect("insert fd") as u64;

        let mut process = Process::with_descriptors(
            Abi::X86_64,
            NonZeroU32::new(1).unwrap(),
            0x50_0000,
            descs,
            Start::default(),
        );
        let mut host = SharedTestHost;
        let mut memory = LinuxMemory {
            space: &space,
            user,
            stack_growth: None,
            shared_mem: Some(&shared_mem),
            shared_files: Some(&shared_files),
            swap: None,
            backing: NoBackingResolver,
        };
        let mut call = |number: u64,
                        arguments: [u64; 6],
                        memory: &mut LinuxMemory<'_, NativeSpace<DummyTables>>|
         -> u64 {
            let mut thread = SharedTestThread;
            match poll_ready(dispatch(
                &mut process,
                Call { number, arguments },
                memory,
                &mut thread,
                &mut host,
            )) {
                ControlFlow::Continue(SyscallOutcome::Return(v)) => v,
                other => panic!("unexpected syscall outcome: {other:?}"),
            }
        };

        const SYS_MMAP: u64 = 9;
        const SYS_MPROTECT: u64 = 10;
        const SYS_MSYNC: u64 = 26;
        const SYS_MADVISE: u64 = 28;
        const PROT_NONE: u64 = 0;
        const PROT_READ: u64 = 1;
        const PROT_RW: u64 = 3;
        const PROT_RX: u64 = 5;
        const MAP_SHARED: u64 = 0x01;
        const MAP_PRIVATE: u64 = 0x02;
        const MS_SYNC: u64 = 4;
        const MADV_DONTNEED: u64 = 4;
        const MADV_FREE: u64 = 8;
        const EACCES_NEG: u64 = (-13i64) as u64;
        const EINVAL_NEG: u64 = (-22i64) as u64;

        // 1. Two MAP_SHARED mappings of the same file share the exact underlying frame,
        //    and a 2-page mapping leaves page 1 beyond EOF (BackingFault -> SIGBUS).
        let map_a = call(
            SYS_MMAP,
            [0x100_0000, 2 * page, PROT_RW, MAP_SHARED, fd, 0],
            &mut memory,
        );
        let map_b = call(
            SYS_MMAP,
            [0x200_0000, page, PROT_RW, MAP_SHARED, fd, 0],
            &mut memory,
        );
        assert_eq!(map_a, 0x100_0000);
        assert_eq!(map_b, 0x200_0000);
        space.write(VirtAddr::new(map_a as usize), b"1111").unwrap();
        let mut seen = [0u8; 20];
        space
            .read(VirtAddr::new(map_b as usize), &mut seen)
            .unwrap();
        assert_eq!(&seen, b"1111----BBBB----CCCC");

        // 2. Concurrent write(2) updates bytes 8..12 without clobbering mmap's dirty 0..4;
        //    mprotect(PROT_NONE) preserves dirty bytes for msync!
        poll_ready(SharedTestHost.write_at(
            &rw_file,
            helios_hal::fs::WritePosition::At(8),
            b"2222",
            &syscall::Credentials::root(),
        ))
        .expect("write(2) succeeds");
        assert_eq!(
            call(SYS_MPROTECT, [map_a, page, PROT_NONE, 0, 0, 0], &mut memory),
            0
        );
        assert_eq!(
            call(SYS_MSYNC, [map_a, page, MS_SYNC, 0, 0, 0], &mut memory),
            0
        );
        assert_eq!(
            backing.lock().as_slice(),
            b"1111----2222----CCCC",
            "msync after PROT_NONE writes only dirty mmap bytes without clobbering write(2)"
        );

        // 3. VM_MAYEXEC: mmap(PROT_READ) on a non-executable file + mprotect(PROT_EXEC) -> EACCES.
        let ro_noexec = call(
            SYS_MMAP,
            [0x300_0000, 2 * page, PROT_READ, MAP_PRIVATE, fd, 0],
            &mut memory,
        );
        assert_eq!(ro_noexec, 0x300_0000);
        assert_eq!(
            call(
                SYS_MPROTECT,
                [ro_noexec, page, PROT_RX, 0, 0, 0],
                &mut memory
            ),
            EACCES_NEG,
            "mprotect(PROT_EXEC) must fail with EACCES when VM_MAYEXEC is false"
        );

        // 4. madvise(MADV_DONTNEED) on file-backed MAP_PRIVATE reloads file bytes,
        //    on MAP_SHARED preserves shared bytes, and MADV_FREE returns EINVAL.
        let priv_rw = call(
            SYS_MMAP,
            [0x400_0000, page, PROT_RW, MAP_PRIVATE, fd, 0],
            &mut memory,
        );
        assert_eq!(priv_rw, 0x400_0000);
        space
            .write(VirtAddr::new(priv_rw as usize), b"DIRTY-PRIV")
            .unwrap();
        assert_eq!(
            call(
                SYS_MADVISE,
                [priv_rw, page, MADV_FREE, 0, 0, 0],
                &mut memory
            ),
            EINVAL_NEG
        );
        assert_eq!(
            call(
                SYS_MADVISE,
                [priv_rw, page, MADV_DONTNEED, 0, 0, 0],
                &mut memory
            ),
            0
        );
        space
            .read(VirtAddr::new(priv_rw as usize), &mut seen)
            .unwrap();
        assert_eq!(
            &seen, b"1111----2222----CCCC",
            "MADV_DONTNEED on file-backed MAP_PRIVATE reloads from file instead of zeroing"
        );
        assert_eq!(
            call(
                SYS_MADVISE,
                [map_b, page, MADV_DONTNEED, 0, 0, 0],
                &mut memory
            ),
            0
        );
        space
            .read(VirtAddr::new(map_b as usize), &mut seen)
            .unwrap();
        assert_eq!(
            &seen, b"1111----2222----CCCC",
            "MADV_DONTNEED on MAP_SHARED preserves shared contents"
        );

        // 5. Beyond-EOF page (map_a + page) triggers BackingFault and delivers SIGBUS.
        assert_eq!(
            space.resolve_fault(VirtAddr::new((map_a + page) as usize), PageFlags::READ),
            Err(NativeError::BackingFault)
        );
        let mut ctx = NativeTestContext {
            entry: VirtAddr::new(0x40_0000),
            stack: VirtAddr::new(0x50_0000),
        };
        assert_eq!(
            poll_ready(process.deliver_bus_fault(map_a + page, &mut ctx, &mut memory, 0)),
            SignalDelivery::Terminated {
                signal: helios_unix::Signal::SIGBUS,
                core_dumped: true,
            }
        );
    }

    #[test]
    fn linux_memory_and_post_wakeup_pipe_read_fault_in_swapped_pages_with_zero_block_on() {
        ensure_pool();
        let page = PhysFrame::SIZE as u64;
        let start = PhysFrame::SIZE;
        let end = 1usize << 32;
        let space = Arc::new(NativeSpace::new(DummyTables, start as u64, end as u64));
        let user = VirtRange::new(VirtAddr::new(start), end - start);

        let mut harness = crate::memory::NativeSwapTestHarness::<NativeSpace<DummyTables>>::new();
        let reg = harness
            .registry()
            .register(Arc::clone(&space), crate::MemoryOwner::new(701), 0);
        let swap_pair = (harness.handle(), reg.space_id());

        let rw = PageFlags::READ | PageFlags::WRITE;
        let base = 0x20_000u64;
        space
            .map(
                VirtRange::new(VirtAddr::new(base as usize), 4 * PhysFrame::SIZE),
                &[],
                rw,
            )
            .unwrap();

        let cjk_page0 = "中文 日本語 한국어 pre-swap-page-0".as_bytes();
        let pipe_payload = "中文 日本語 한국어 post-wakeup pipe payload".as_bytes();
        space
            .write(VirtAddr::new(base as usize), cjk_page0)
            .unwrap();
        space
            .write(VirtAddr::new((base + page) as usize), &[0xaa; 64])
            .unwrap();
        space
            .atomic_store_u32(VirtAddr::new((base + 2 * page) as usize), 0x1122_3344)
            .unwrap();
        space
            .write(VirtAddr::new((base + 3 * page) as usize), b"discard-me")
            .unwrap();

        let mut process = Process::<helios_linux::syscall::NoBacking>::new(
            Abi::X86_64,
            NonZeroU32::new(10).unwrap(),
            0x50_0000,
        );
        let (mut thread, mut output) = (DummyThread, DummyOutput);
        let pipe_fds_addr = base + page + 0x400;
        const SYS_PIPE2: u64 = 293;
        const SYS_READ: u64 = 0;
        {
            let mut memory = LinuxMemory {
                space: &*space,
                user,
                stack_growth: None,
                shared_mem: None,
                shared_files: None,
                swap: Some(swap_pair.clone()),
                backing: NoBackingResolver,
            };
            let ret = poll_ready(syscall::dispatch(
                &mut process,
                Call {
                    number: SYS_PIPE2,
                    arguments: [pipe_fds_addr, 0, 0, 0, 0, 0],
                },
                &mut memory,
                &mut thread,
                &mut output,
            ));
            assert_eq!(ret, ControlFlow::Continue(SyscallOutcome::Return(0)));
        }
        let mut fd_bytes = [0u8; 8];
        space
            .read(VirtAddr::new(pipe_fds_addr as usize), &mut fd_bytes)
            .unwrap();
        let rfd = u64::from(u32::from_le_bytes(fd_bytes[0..4].try_into().unwrap()));
        let wfd = u32::from_le_bytes(fd_bytes[4..8].try_into().unwrap()) as i32;
        let pipe_writer = match process
            .descriptor_entry(wfd)
            .expect("pipe write fd must exist")
            .descriptor
        {
            helios_unix::FileDescriptor::PipeWrite { writer, .. } => writer,
            _ => panic!("expected PipeWrite descriptor"),
        };

        // 1. Start a blocking `read(rfd, base + page, pipe_payload.len())` while page 1 is resident.
        let mut read_memory = LinuxMemory {
            space: &*space,
            user,
            stack_growth: None,
            shared_mem: None,
            shared_files: None,
            swap: Some(swap_pair.clone()),
            backing: NoBackingResolver,
        };
        let mut read_thread = DummyThread;
        let mut read_output = DummyOutput;
        {
            let mut read_fut = core::pin::pin!(syscall::dispatch(
                &mut process,
                Call {
                    number: SYS_READ,
                    arguments: [rfd, base + page, pipe_payload.len() as u64, 0, 0, 0],
                },
                &mut read_memory,
                &mut read_thread,
                &mut read_output,
            ));
            let mut cx = Context::from_waker(core::task::Waker::noop());
            assert!(
                matches!(read_fut.as_mut().poll(&mut cx), Poll::Pending),
                "blocking pipe read must park when pipe is empty"
            );

            // 2. While `read` is parked, evict ALL 4 private pages under Yellow idle pressure!
            let now = crate::IDLE_SWAP_AFTER.as_nanos() as u64 + 1_000_000;
            let moved = harness.evict_idle(
                now,
                crate::IDLE_SWAP_AFTER.as_nanos() as u64,
                crate::SWAP_BATCH_BYTES,
            );
            assert_eq!(moved, 4 * PhysFrame::SIZE);
            assert_eq!(space.swapped_bytes(), 4 * page);
            assert!(
                space
                    .swapped_token(VirtAddr::new((base + page) as usize))
                    .is_some()
            );
            assert_eq!(harness.stats().pages_out(), 4);
            let stats = harness.stats();
            assert_eq!(
                stats.zero.pages
                    + stats.store.pages
                    + stats.store.parked_pages
                    + stats.disk.map_or(0, |d| d.pages),
                4
            );

            // 3. Push the CJK payload into the pipe, waking the parked `read` syscall.
            assert!(matches!(
                pipe_writer.try_write(Bytes::copy_from_slice(pipe_payload)),
                helios_sync::TryWrite::Written
            ));

            // 4. First poll after wakeup drains the pipe, hits NativeError::Swapped on
            //    `memory.write(base + page, ...)` and parks on `SwapHandle::fault_in_native`
            //    with zero `block_on`!
            assert!(
                matches!(read_fut.as_mut().poll(&mut cx), Poll::Pending),
                "post-wakeup write into swapped buffer must park asynchronously on SwapFaultIn"
            );

            // 5. Drive `SwapService::serve_faults`, then poll `read` to completion.
            harness.serve_faults();
            match read_fut.as_mut().poll(&mut cx) {
                Poll::Ready(ControlFlow::Continue(SyscallOutcome::Return(n))) => {
                    assert_eq!(n, pipe_payload.len() as u64);
                }
                other => panic!("unexpected post-wakeup read outcome: {other:?}"),
            }
        }

        // Verify post-wakeup CJK payload landed byte-exact with zero lost bytes.
        let mut recv_out = vec![0u8; pipe_payload.len()];
        space
            .read(VirtAddr::new((base + page) as usize), &mut recv_out)
            .unwrap();
        assert_eq!(recv_out, pipe_payload);

        // 6. Non-blocking `try_atomic_load_u32` returns Ok(None) on swapped page 2,
        //    while async `atomic_compare_exchange_u32` faults it in asynchronously.
        let mut memory = LinuxMemory {
            space: &*space,
            user,
            stack_growth: None,
            shared_mem: None,
            shared_files: None,
            swap: Some(swap_pair),
            backing: NoBackingResolver,
        };
        assert_eq!(memory.try_atomic_load_u32(base + 2 * page), Ok(None));
        {
            let mut cas_fut = core::pin::pin!(memory.atomic_compare_exchange_u32(
                base + 2 * page,
                0x1122_3344,
                0x5566_7788
            ));
            let mut cx = Context::from_waker(core::task::Waker::noop());
            assert!(matches!(cas_fut.as_mut().poll(&mut cx), Poll::Pending));
            harness.serve_faults();
            assert_eq!(
                cas_fut.as_mut().poll(&mut cx),
                Poll::Ready(Ok(Ok(0x1122_3344)))
            );
        }
        assert_eq!(
            memory.try_atomic_load_u32(base + 2 * page),
            Ok(Some(0x5566_7788))
        );

        // 7. Async `UserMemory::read` on swapped page 0 faults in byte-exact CJK contents.
        let mut page0_out = vec![0u8; cjk_page0.len()];
        {
            let mut read0_fut = core::pin::pin!(memory.read(base, &mut page0_out));
            let mut cx = Context::from_waker(core::task::Waker::noop());
            assert!(matches!(read0_fut.as_mut().poll(&mut cx), Poll::Pending));
            harness.serve_faults();
            assert_eq!(read0_fut.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        }
        assert_eq!(page0_out, cjk_page0);

        // 8. `MADV_DONTNEED` (`discard`) on swapped page 3 orphans its token; `release_orphans`
        //    frees 100% of swap extents (zero leaks!).
        assert!(
            space
                .swapped_token(VirtAddr::new((base + 3 * page) as usize))
                .is_some()
        );
        memory.discard(base + 3 * page, page);
        assert_eq!(space.swapped_bytes(), 0);
        harness.release_orphans();
        assert_eq!(harness.live_extents(), 0);
        let after_discard = harness.stats();
        assert_eq!(after_discard.zero.pages, 0);
        assert_eq!(after_discard.store.pages, 0);
        assert_eq!(after_discard.disk.map_or(0, |d| d.stored_bytes), 0);

        drop(reg);
        harness.release_orphans();
        assert_eq!(harness.live_extents(), 0);
    }

    #[test]
    fn native_swap_fork_prefaults_swapped_parent_preserves_cow_and_reports_proc_vmswap() {
        ensure_pool();
        let page = PhysFrame::SIZE as u64;
        let start = PhysFrame::SIZE;
        let end = 1usize << 32;
        let parent_space = Arc::new(NativeSpace::new(DummyTables, start as u64, end as u64));

        let mut harness = crate::memory::NativeSwapTestHarness::<NativeSpace<DummyTables>>::new();
        let parent_reg =
            harness
                .registry()
                .register(Arc::clone(&parent_space), crate::MemoryOwner::new(801), 0);

        let rw = PageFlags::READ | PageFlags::WRITE;
        let base = 0x30_000u64;
        parent_space
            .map(
                VirtRange::new(VirtAddr::new(base as usize), 2 * PhysFrame::SIZE),
                &[],
                rw,
            )
            .unwrap();
        let p0_data = "中文 日本語 한국어 fork-parent-page-0".as_bytes();
        let p1_data = "中文 日本語 한국어 fork-parent-page-1".as_bytes();
        parent_space
            .write(VirtAddr::new(base as usize), p0_data)
            .unwrap();
        parent_space
            .write(VirtAddr::new((base + page) as usize), p1_data)
            .unwrap();

        // Register in ProcRegistry and evict both pages under Yellow pressure.
        let uts = triomphe::Arc::new(spin::Mutex::new(crate::vfs::SharedUts {
            hostname: helios_linux::syscall::UtsField::UNSET,
            domainname: helios_linux::syscall::UtsField::UNSET,
        }));
        let proc_reg = crate::ProcRegistry::new(uts, 2);
        let mut rec = crate::ProcProcessRecord::minimal(42, 1, "swapper", "/linux/native-swap");
        rec.swap_space_id = parent_reg.space_id();
        rec.vm_rss_bytes = parent_space.resident_bytes();
        rec.vm_swap_bytes = parent_space.swapped_bytes();
        proc_reg.register_process(rec);

        let now = crate::IDLE_SWAP_AFTER.as_nanos() as u64 + 1_000_000;
        let moved = harness.evict_idle(
            now,
            crate::IDLE_SWAP_AFTER.as_nanos() as u64,
            crate::SWAP_BATCH_BYTES,
        );
        assert_eq!(moved, 2 * PhysFrame::SIZE);
        assert_eq!(parent_space.swapped_bytes(), 2 * page);

        // Refresh ProcRegistry from `NativeSpaceRegistry::space_memory_stats` (same path as `/proc`).
        let stats_before = harness.registry().space_memory_stats();
        proc_reg.update_all_processes(|record| {
            if let Some(&(_, rss, swap)) = stats_before
                .iter()
                .find(|&&(id, _, _)| id == record.swap_space_id)
            {
                record.vm_rss_bytes = rss;
                record.vm_swap_bytes = swap;
            }
        });
        let snap = proc_reg.process(42).expect("process record");
        assert_eq!(snap.vm_swap_bytes, 2 * page);
        let proc_fs = crate::ProcFs::new(helios_hal::fs::DeviceId::new(1), proc_reg.clone());
        let status_before = poll_ready(helios_hal::fs::FileSystem::read_at(
            &proc_fs,
            helios_hal::fs::FsPath::new("42/status").unwrap(),
            0,
            8192,
        ))
        .expect("read /proc/42/status");
        let status_before = core::str::from_utf8(&status_before).unwrap();
        assert!(
            status_before.contains("VmSwap:\t       8 kB\n"),
            "status_before:\n{status_before}"
        );

        // `clone_cow` refuses while swapped pages remain, then succeeds after async pre-fault.
        assert_eq!(parent_space.clone_cow().err(), Some(NativeError::Swapped));
        let swap_handle = harness.handle();
        let parent_id = parent_reg.space_id();
        while let Some(swapped_page) = parent_space.first_swapped_page() {
            let mut fut = core::pin::pin!(swap_handle.fault_in_native(parent_id, swapped_page));
            let mut cx = Context::from_waker(core::task::Waker::noop());
            assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
            harness.serve_faults();
            assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        }
        let child_space = Arc::new(parent_space.clone_cow().expect("clone_cow after pre-fault"));
        let child_reg =
            harness
                .registry()
                .register(Arc::clone(&child_space), crate::MemoryOwner::new(802), 0);

        // Both parent and child read byte-exact CJK contents; child write triggers CoW isolation.
        let mut child_p0 = vec![0u8; p0_data.len()];
        let mut child_p1 = vec![0u8; p1_data.len()];
        child_space
            .read(VirtAddr::new(base as usize), &mut child_p0)
            .unwrap();
        child_space
            .read(VirtAddr::new((base + page) as usize), &mut child_p1)
            .unwrap();
        assert_eq!(child_p0, p0_data);
        assert_eq!(child_p1, p1_data);

        let child_private = "中文 日本語 한국어 child-private-cow".as_bytes();
        child_space
            .write(VirtAddr::new(base as usize), child_private)
            .unwrap();
        let mut parent_p0 = vec![0u8; p0_data.len()];
        parent_space
            .read(VirtAddr::new(base as usize), &mut parent_p0)
            .unwrap();
        assert_eq!(parent_p0, p0_data);

        // Evict child's now-private page 0 (CoW page 1 stays resident!), then resolve via Stop::Fault path.
        parent_reg.record_activity(now);
        let moved_child = harness.evict_idle(
            now,
            crate::IDLE_SWAP_AFTER.as_nanos() as u64,
            crate::SWAP_BATCH_BYTES,
        );
        assert_eq!(moved_child, PhysFrame::SIZE);
        assert_eq!(
            child_space.resolve_fault(VirtAddr::new(base as usize), PageFlags::READ),
            Err(NativeError::Swapped)
        );
        {
            let mut fut = core::pin::pin!(
                swap_handle.fault_in_native(child_reg.space_id(), VirtAddr::new(base as usize))
            );
            let mut cx = Context::from_waker(core::task::Waker::noop());
            assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
            harness.serve_faults();
            assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        }
        child_space
            .resolve_fault(VirtAddr::new(base as usize), PageFlags::READ)
            .unwrap();
        let mut child_after = vec![0u8; child_private.len()];
        child_space
            .read(VirtAddr::new(base as usize), &mut child_after)
            .unwrap();
        assert_eq!(child_after, child_private);

        // `/proc/42/status` now reports `VmSwap: 0 kB`.
        let stats_after = harness.registry().space_memory_stats();
        proc_reg.update_all_processes(|record| {
            if let Some(&(_, rss, swap)) = stats_after
                .iter()
                .find(|&&(id, _, _)| id == record.swap_space_id)
            {
                record.vm_rss_bytes = rss;
                record.vm_swap_bytes = swap;
            }
        });
        let status_after = poll_ready(helios_hal::fs::FileSystem::read_at(
            &proc_fs,
            helios_hal::fs::FsPath::new("42/status").unwrap(),
            0,
            8192,
        ))
        .expect("read /proc/42/status");
        let status_after = core::str::from_utf8(&status_after).unwrap();
        assert!(
            status_after.contains("VmSwap:\t       0 kB\n"),
            "status_after:\n{status_after}"
        );

        // Drop both registrations (simulating execve/exit) and verify zero leaked swap extents.
        drop(child_reg);
        drop(parent_reg);
        harness.release_orphans();
        assert_eq!(harness.live_extents(), 0);
        let after_discard = harness.stats();
        assert_eq!(after_discard.zero.pages, 0);
        assert_eq!(after_discard.store.pages, 0);
        assert_eq!(after_discard.disk.map_or(0, |d| d.stored_bytes), 0);
    }

    #[test]
    fn native_space_guard_pages_and_live_proc_maps_with_anon_names() {
        ensure_pool();
        let page = PhysFrame::SIZE as u64;
        let start = PhysFrame::SIZE;
        let end = 1usize << 32;
        let space = Arc::new(NativeSpace::new(DummyTables, start as u64, end as u64));
        let user = VirtRange::new(VirtAddr::new(start), end - start);

        let proc_id = core::num::NonZeroU32::new(10).unwrap();
        let mut proc =
            syscall::Process::<syscall::NoBacking>::new(syscall::Abi::X86_64, proc_id, 0x40_0000);
        let mapped_range = space
            .map_anywhere(
                VirtAddr::new(0x20_0000),
                (3 * page) as usize,
                PageFlags::READ | PageFlags::WRITE,
            )
            .unwrap();
        let base = mapped_range.start.raw() as u64;
        space
            .write(VirtAddr::new(base as usize), b"guard-data")
            .unwrap();
        space
            .write(VirtAddr::new((base + page) as usize), b"keep-data")
            .unwrap();

        // Install guard page on middle page (base + page), keeping page 0 and page 2 accessible.
        space
            .set_guard(
                VirtRange::new(VirtAddr::new((base + page) as usize), page as usize),
                true,
            )
            .unwrap();
        assert_eq!(
            space.resolve_fault(VirtAddr::new((base + page) as usize), PageFlags::READ),
            Err(NativeError::NotMapped)
        );
        let mut probe = [0u8; 4];
        assert_eq!(
            space.read(VirtAddr::new((base + page) as usize), &mut probe),
            Err(NativeError::NotMapped)
        );
        assert_eq!(
            space.write(VirtAddr::new((base + page) as usize), b"x"),
            Err(NativeError::NotMapped)
        );
        assert_eq!(
            space.atomic_load_u32(VirtAddr::new((base + page) as usize)),
            Err(NativeError::NotMapped)
        );
        // Protecting the enclosing range preserves guard status and region visibility.
        space
            .protect(
                VirtRange::new(VirtAddr::new(base as usize), (3 * page) as usize),
                PageFlags::READ | PageFlags::WRITE,
            )
            .unwrap();
        assert_eq!(
            space.resolve_fault(VirtAddr::new((base + page) as usize), PageFlags::WRITE),
            Err(NativeError::NotMapped)
        );
        // clone_cow preserves guard markers on child.
        let child_space = space.clone_cow().unwrap();
        assert_eq!(
            child_space.resolve_fault(VirtAddr::new((base + page) as usize), PageFlags::READ),
            Err(NativeError::NotMapped)
        );
        // Removing the guard restores zero-filled on-demand pages.
        space
            .set_guard(
                VirtRange::new(VirtAddr::new((base + page) as usize), page as usize),
                false,
            )
            .unwrap();
        space
            .resolve_fault(VirtAddr::new((base + page) as usize), PageFlags::READ)
            .unwrap();
        space
            .read(VirtAddr::new((base + page) as usize), &mut probe)
            .unwrap();
        assert_eq!(probe, [0u8; 4]);

        // Name subrange [base, base + 2*page) via PR_SET_VMA_ANON_NAME and verify
        // build_live_proc_maps surfaces `[anon:v8_heap]` for those pages.
        let mut mem = LinuxMemory {
            space: &*space,
            user,
            stack_growth: None,
            shared_mem: None,
            shared_files: None,
            swap: None,
            backing: NoBackingResolver,
        };
        let name_addr = base;
        poll_ready(mem.write(name_addr, b"v8_heap\0")).unwrap();
        struct GuardTestThread;
        impl syscall::Thread<syscall::NoBacking> for GuardTestThread {
            fn thread_pointer(&self) -> u64 {
                0
            }
            fn set_thread_pointer(&mut self, _: u64) -> Result<(), syscall::Denied> {
                Err(syscall::Denied)
            }
            fn spawn_thread(
                &mut self,
                _: syscall::Process<syscall::NoBacking>,
                _: syscall::SpawnedThread,
            ) -> Result<(), syscall::SpawnError> {
                unreachable!()
            }
        }
        struct GuardTestHost;
        impl syscall::Network<helios_unix::NoNetwork> for GuardTestHost {
            fn to_ip(&self, a: core::convert::Infallible) -> syscall::IpAddr {
                match a {}
            }
            fn encode_ip(&self, _: syscall::IpAddr) -> core::convert::Infallible {
                unreachable!()
            }
        }
        impl syscall::Stdio for GuardTestHost {
            async fn write(
                &mut self,
                _: syscall::Stream,
                bytes: &[u8],
            ) -> Result<usize, syscall::WriteError> {
                Ok(bytes.len())
            }
            async fn read_input(&mut self, _: usize) -> Result<Bytes, syscall::Denied> {
                Err(syscall::Denied)
            }
        }
        impl syscall::Clock for GuardTestHost {
            fn now_nanos(&self) -> u64 {
                0
            }
            async fn sleep_until(&self, _: u64) {}
        }
        impl syscall::System for GuardTestHost {
            fn realtime_nanos(&self) -> u64 {
                0
            }
            fn set_realtime_nanos(&mut self, _: u64) -> Result<(), syscall::Denied> {
                Err(syscall::Denied)
            }
            fn cpu_nanos(&self) -> u64 {
                0
            }
            fn fill_random(&mut self, _: &mut [u8]) {}
            fn memory(&self) -> syscall::MemoryTotals {
                syscall::MemoryTotals {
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
        impl syscall::Filesystem<syscall::NoBacking> for GuardTestHost {}
        impl syscall::Tty for GuardTestHost {}
        impl syscall::Drm<syscall::NoBacking> for GuardTestHost {}
        impl syscall::UnixBridge<syscall::NoBacking> for GuardTestHost {}
        let mut dummy_thread = GuardTestThread;
        let mut dummy_host = GuardTestHost;
        let prctl_num = {
            let mut found = None;
            for n in 0..=450 {
                if syscall::Abi::X86_64.operation(n) == syscall::Operation::Prctl {
                    found = Some(n);
                    break;
                }
            }
            found.unwrap()
        };
        let res = poll_ready(syscall::dispatch(
            &mut proc,
            syscall::Call {
                number: prctl_num,
                arguments: [0x5356_4d41, 0, base, 2 * page, name_addr, 0],
            },
            &mut mem,
            &mut dummy_thread,
            &mut dummy_host,
        ));
        assert!(matches!(
            res,
            core::ops::ControlFlow::Continue(syscall::SyscallOutcome::Return(0))
        ));

        let snapshot = proc.maps_source().snapshot();
        let live = build_live_proc_maps(&*space, user, &[], &snapshot);
        assert!(
            live.iter().any(|m| m.start == base
                && m.end == base + 2 * page
                && m.pathname == "[anon:v8_heap]"),
            "live maps: {live:?}"
        );
        assert!(
            live.iter().any(|m| m.start == base + 2 * page
                && m.end == base + 3 * page
                && m.pathname.is_empty()),
            "live maps: {live:?}"
        );
    }

    #[test]
    fn snapshot_process_fds_labels_timerfd_signalfd_and_pidfd() {
        type TestRes = LinuxResources<crate::test_support::TestNetworkService, crate::NoVsock>;
        let mut table = Descriptors::<TestRes>::new();
        let tfd = table
            .insert_entry(helios_unix::FileDescriptorEntry::new(
                helios_unix::FileDescriptor::Timer(helios_unix::TimerFd::new(
                    helios_unix::TimerClock::Monotonic,
                )),
                true,
            ))
            .unwrap();
        let sfd = table
            .insert_entry(helios_unix::FileDescriptorEntry::new(
                helios_unix::FileDescriptor::Signal(helios_unix::SignalFd::new(
                    helios_unix::SignalSet::EMPTY.with(helios_unix::Signal::SIGUSR1),
                )),
                true,
            ))
            .unwrap();
        let pfd = table
            .insert_entry(helios_unix::FileDescriptorEntry::new(
                helios_unix::FileDescriptor::PidFd(helios_unix::PidFd::new(
                    core::num::NonZeroU32::new(7).unwrap(),
                    1,
                )),
                true,
            ))
            .unwrap();
        let entries = snapshot_process_fds(&table);
        let target_for = |fd: u32| {
            entries
                .iter()
                .find(|entry| entry.fd == fd as i32)
                .map(|entry| entry.target.as_str())
        };
        assert_eq!(target_for(tfd), Some("anon_inode:[timerfd]"));
        assert_eq!(target_for(sfd), Some("anon_inode:[signalfd]"));
        assert_eq!(target_for(pfd), Some("anon_inode:[pidfd]"));
    }

    #[test]
    fn proc_fd_snapshot_labels_inotify_as_anon_inode_inotify() {
        let service = crate::FsWatchService::default();
        let watcher = service.create_watcher().expect("watcher");
        let mut table = helios_unix::DescriptorSlots::<
            helios_unix::FileDescriptorEntry<
                FsDescriptor,
                crate::UnixNetwork<crate::test_support::TestNetworkService, crate::NoVsock>,
                EpollUserData,
                crate::FsWatcher,
            >,
        >::new();
        let fd = table
            .insert_entry(helios_unix::FileDescriptorEntry::new(
                helios_unix::FileDescriptor::Inotify(watcher),
                true,
            ))
            .expect("insert inotify fd");
        let snapshot = snapshot_process_fds(&table);
        let entry = snapshot
            .iter()
            .find(|entry| entry.fd == fd as i32)
            .expect("inotify fd in /proc snapshot");
        assert_eq!(entry.target, "anon_inode:inotify");
    }

    #[test]
    fn demand_paged_file_mmap_shares_clean_frames_cow_coherence_sigbus_madvise_and_authority() {
        use helios_hal::fs::{
            FileSystem as _, FilledWrite as _, FsPath, NodeKind, OpenFlags, PreparedWrite as _,
            WritePosition,
        };
        use helios_linux::syscall::{self, Credentials, FileAccess, FileStat, UtsField, dispatch};

        use crate::linux_container::{
            ContainerConfig, ContainerId, ContainerMountSharing, ContainerMountSpec, LinuxContainer,
        };
        use crate::test_support::UnsupportedStorage;
        use crate::vfs::{BOOT_DEVICE, MountTable, Namespace, SharedOwner};
        use crate::{
            BootFs, DirectoryAuthorityRights, EmbeddedBootFs, ProcessAuthority, StoragePayer,
        };

        ensure_pool();
        let page = PhysFrame::SIZE as u64;
        let payer = StoragePayer::for_test();

        let boot_fs = BootFs::new(EmbeddedBootFs::new(&[], &[]), BOOT_DEVICE);
        let host_ns = Namespace::<UnsupportedStorage>::new(MountTable::new(boot_fs, 8));
        let write_host_file = |dir: &str, name: &str, data: &[u8]| {
            let root = host_ns.resolve("/").expect("resolve host root");
            poll_ready(async {
                let _ = root
                    .fs()
                    .create_directory(FsPath::new(dir).expect("dir"), 0, &payer)
                    .await;
                let rel = alloc::format!("{dir}/{name}");
                let path = FsPath::new(&rel).expect("path");
                root.fs()
                    .open(path, OpenFlags::CREATE | OpenFlags::TRUNCATE, 0, &payer)
                    .await
                    .expect("create host file");
                let prep = root
                    .fs()
                    .prepare_write(path, WritePosition::At(0), data.len(), 0, &payer)
                    .await
                    .expect("prepare host write");
                prep.fill(|off, dst| dst.copy_from_slice(&data[off..off + dst.len()]))
                    .submit()
                    .await
                    .expect("submit host write");
            });
        };

        let mut data_bytes = alloc::vec![0u8; 4 * PhysFrame::SIZE + 500];
        for p in 0..4usize {
            let tag = b'A' + p as u8;
            data_bytes[p * PhysFrame::SIZE..(p + 1) * PhysFrame::SIZE].fill(tag);
        }
        data_bytes[4 * PhysFrame::SIZE..].fill(b'T');
        write_host_file("rw_src", "data.bin", &data_bytes);

        let mut shared_bytes = alloc::vec![b'S'; 2 * PhysFrame::SIZE];
        shared_bytes[..16].copy_from_slice(b"INITIAL-SHARED--");
        shared_bytes[2048..2064].copy_from_slice(b"MIDPAGE-INITIAL-");
        write_host_file("rw_src", "shared.bin", &shared_bytes);

        let ro_bytes = alloc::vec![b'R'; 4 * PhysFrame::SIZE];
        write_host_file("ro_src", "assets.pak", &ro_bytes);
        write_host_file("noexec_src", "lib.bin", &[0x90u8; PhysFrame::SIZE]);

        let root_auth = ProcessAuthority::root();
        let container = Arc::new(
            poll_ready(LinuxContainer::create(
                ContainerId::new(core::num::NonZeroU64::new(10).unwrap()),
                &root_auth,
                &host_ns,
                ProcessAuthority::root(),
                ContainerConfig {
                    root: ContainerMountSpec {
                        source_path: String::from("/rw_src"),
                        target_path: String::from("/"),
                        rights: DirectoryAuthorityRights::READ
                            | DirectoryAuthorityRights::WRITE
                            | DirectoryAuthorityRights::EXECUTE,
                        sharing: ContainerMountSharing::Shared,
                    },
                    mounts: alloc::vec![
                        ContainerMountSpec {
                            source_path: String::from("/ro_src"),
                            target_path: String::from("/ro"),
                            rights: DirectoryAuthorityRights::READ,
                            sharing: ContainerMountSharing::Shared,
                        },
                        ContainerMountSpec {
                            source_path: String::from("/noexec_src"),
                            target_path: String::from("/noexec"),
                            rights: DirectoryAuthorityRights::READ,
                            sharing: ContainerMountSharing::Shared,
                        },
                    ],
                    shared_owner: SharedOwner { uid: 0, gid: 0 },
                    credentials: Credentials::root(),
                    hostname: UtsField::from_bytes(b"pagecache-a").unwrap(),
                    domainname: UtsField::from_bytes(b"").unwrap(),
                    socket_bridges: Vec::new(),
                },
            ))
            .expect("create container"),
        );

        let creds = Credentials::root();
        let open_container_desc = |path: &str, write: bool| -> FsDescriptor {
            let (info, container_path, mount_hold) = poll_ready(container.filesystem().open_at(
                "/",
                path,
                syscall::OpenRequest {
                    read: true,
                    write,
                    create: false,
                    exclusive: false,
                    truncate: false,
                    append: false,
                    directory: false,
                    nofollow: false,
                    nonblock: false,
                    noctty: false,
                    sync: false,
                    dsync: false,
                    path_only: false,
                    mode: 0,
                    umask: 0,
                },
                &creds,
                0,
                &payer,
            ))
            .expect("open container path");
            let mut flags = FsDescriptorFlags::READ;
            if write {
                flags |= FsDescriptorFlags::WRITE;
            }
            FsDescriptor {
                path: container_path,
                kind: crate::ComponentFsNodeKind::File,
                flags,
                identity: Some(crate::vfs::object_identity(&info.metadata)),
                mount: mount_hold,
                open: None,
                drm: Default::default(),
                close_watch: None,
            }
        };

        struct MiniRes;
        impl Resources for MiniRes {
            type File = FsDescriptor;
            type Network = helios_unix::NoNetwork;
            type Data = u64;
            type Inotify = helios_unix::NoInotify;
        }
        struct MiniBacking<'a> {
            space: &'a NativeSpace<DummyTables>,
            shared_mem: &'a Mutex<SharedMemoryTable>,
            container: &'a Arc<LinuxContainer<UnsupportedStorage>>,
            maps: syscall::ProcMapsSource<MiniRes>,
        }
        impl BackingFaultResolver for MiniBacking<'_> {
            fn handles_backing(&self) -> bool {
                true
            }
            async fn resolve_page(
                &self,
                page_va: VirtAddr,
                for_write: bool,
            ) -> Result<(), BackingFaultError> {
                let vma = self
                    .maps
                    .lookup_vma(page_va.raw() as u64)
                    .ok_or(BackingFaultError::NotMapped)?;
                resolve_backing_page_in_container(
                    self.space,
                    self.shared_mem,
                    self.container,
                    self.container.filesystem(),
                    &[],
                    vma,
                    page_va,
                    for_write,
                )
                .await
            }
        }
        struct MiniHost<'a> {
            container: &'a Arc<LinuxContainer<UnsupportedStorage>>,
            shared_mem: &'a Mutex<SharedMemoryTable>,
            space: &'a NativeSpace<DummyTables>,
            payer: &'a StoragePayer,
        }
        impl syscall::Network<helios_unix::NoNetwork> for MiniHost<'_> {
            fn to_ip(&self, a: core::convert::Infallible) -> syscall::IpAddr {
                match a {}
            }
            fn encode_ip(&self, _: syscall::IpAddr) -> core::convert::Infallible {
                unreachable!()
            }
        }
        impl syscall::Stdio for MiniHost<'_> {
            async fn write(
                &mut self,
                _: syscall::Stream,
                b: &[u8],
            ) -> Result<usize, syscall::WriteError> {
                Ok(b.len())
            }
            async fn read_input(&mut self, _: usize) -> Result<Bytes, syscall::Denied> {
                Err(syscall::Denied)
            }
        }
        impl syscall::Clock for MiniHost<'_> {
            fn now_nanos(&self) -> u64 {
                0
            }
            async fn sleep_until(&self, _: u64) {}
        }
        impl syscall::System for MiniHost<'_> {
            fn realtime_nanos(&self) -> u64 {
                0
            }
            fn set_realtime_nanos(&mut self, _: u64) -> Result<(), syscall::Denied> {
                Err(syscall::Denied)
            }
            fn cpu_nanos(&self) -> u64 {
                0
            }
            fn fill_random(&mut self, _: &mut [u8]) {}
            fn memory(&self) -> syscall::MemoryTotals {
                syscall::MemoryTotals {
                    total_bytes: 0,
                    free_bytes: 0,
                }
            }
            fn process_count(&self) -> u32 {
                2
            }
            fn kernel_version(&self) -> &str {
                "test"
            }
        }
        impl syscall::Tty for MiniHost<'_> {}
        impl syscall::Drm<MiniRes> for MiniHost<'_> {}
        impl syscall::UnixBridge<MiniRes> for MiniHost<'_> {}
        impl syscall::Filesystem<MiniRes> for MiniHost<'_> {
            fn file_access(&self, file: &FsDescriptor) -> FileAccess {
                match (
                    file.flags.contains(FsDescriptorFlags::READ),
                    file.flags.contains(FsDescriptorFlags::WRITE),
                ) {
                    (true, true) => FileAccess::ReadWrite,
                    (true, false) => FileAccess::ReadOnly,
                    (false, true) => FileAccess::WriteOnly,
                    (false, false) => FileAccess::PathOnly,
                }
            }
            fn can_exec_file(&self, file: &FsDescriptor) -> bool {
                self.container.filesystem().can_exec(&file.path)
            }
            fn same_file(&self, a: &FsDescriptor, b: &FsDescriptor) -> bool {
                a.identity.is_some() && a.identity == b.identity
            }
            async fn stat_file(&self, file: &FsDescriptor) -> Result<FileStat, syscall::FsOpError> {
                let info = self.container.filesystem().stat_descriptor(file).await?;
                Ok(FileStat {
                    dev: info.metadata.id.device.raw(),
                    ino: info.metadata.id.inode,
                    kind: NodeKind::File,
                    permissions: info.unix.permissions,
                    nlink: 1,
                    uid: info.unix.uid,
                    gid: info.unix.gid,
                    rdev: info.rdev,
                    size: info.metadata.size,
                    access_nanos: 0,
                    modified_nanos: 0,
                    status_nanos: 0,
                })
            }
            async fn read_at(
                &self,
                file: &FsDescriptor,
                offset: u64,
                max_bytes: usize,
            ) -> Result<Bytes, syscall::FsOpError> {
                self.container
                    .filesystem()
                    .read_descriptor_at(file, offset, max_bytes)
                    .await
            }
            async fn write_at(
                &mut self,
                file: &FsDescriptor,
                position: WritePosition,
                bytes: &[u8],
                creds: &Credentials,
            ) -> Result<helios_hal::fs::Landed, syscall::FsOpError> {
                let landed = self
                    .container
                    .filesystem()
                    .write_at(&file.path, position, bytes, creds, 0, self.payer)
                    .await?;
                if landed.len > 0
                    && let Some(id) = file.identity
                {
                    self.container.shared_files().apply_file_write(
                        id.domain().raw(),
                        id.local(),
                        landed.offset,
                        &bytes[..landed.len],
                    );
                }
                Ok(landed)
            }
            async fn set_size_file(
                &mut self,
                file: &FsDescriptor,
                size: u64,
                creds: &Credentials,
            ) -> Result<(), syscall::FsOpError> {
                self.container
                    .filesystem()
                    .set_size(&file.path, size, creds, 0, self.payer)
                    .await?;
                if let Some(id) = file.identity {
                    let key = (id.domain().raw(), id.local());
                    self.container.shared_files().truncate(key.0, key.1, size);
                    let page_u64 = PhysFrame::SIZE as u64;
                    let eof_page = size.div_ceil(page_u64) * page_u64;
                    let ranges = self.shared_mem.lock().pages_beyond_eof(key, eof_page);
                    for (start, end) in ranges {
                        let _ = self.space.discard(page_range(start, end - start));
                    }
                }
                Ok(())
            }
            async fn sync(&self, _: &FsDescriptor, _: bool) -> Result<(), syscall::FsOpError> {
                Ok(())
            }
        }
        struct MiniThread;
        impl syscall::Thread<MiniRes> for MiniThread {
            fn thread_pointer(&self) -> u64 {
                0
            }
            fn set_thread_pointer(&mut self, _: u64) -> Result<(), syscall::Denied> {
                Err(syscall::Denied)
            }
            fn spawn_thread(
                &mut self,
                _: Process<MiniRes>,
                _: syscall::SpawnedThread,
            ) -> Result<(), syscall::SpawnError> {
                unreachable!()
            }
        }

        let user = VirtRange::new(
            VirtAddr::new(PhysFrame::SIZE),
            (1usize << 32) - PhysFrame::SIZE,
        );
        let space_a = Arc::new(NativeSpace::new(DummyTables, page, 1u64 << 32));
        let space_b = Arc::new(NativeSpace::new(DummyTables, page, 1u64 << 32));
        let shared_mem_a = Arc::new(Mutex::new(SharedMemoryTable::new()));
        let shared_mem_b = Arc::new(Mutex::new(SharedMemoryTable::new()));

        let insert_file = |descs: &mut Descriptors<MiniRes>, desc: FsDescriptor| -> u64 {
            descs
                .insert_entry(helios_unix::FileDescriptorEntry::new(
                    helios_unix::FileDescriptor::File(helios_unix::OpenFile::new(desc)),
                    false,
                ))
                .expect("insert fd") as u64
        };
        let make_proc = |pid: u32| {
            let mut descs = syscall::standard_streams::<MiniRes>();
            let fd_data = insert_file(&mut descs, open_container_desc("/data.bin", true));
            let fd_shared = insert_file(&mut descs, open_container_desc("/shared.bin", true));
            let fd_ro = insert_file(&mut descs, open_container_desc("/ro/assets.pak", false));
            let fd_noexec = insert_file(&mut descs, open_container_desc("/noexec/lib.bin", false));
            let proc = Process::with_descriptors(
                Abi::X86_64,
                NonZeroU32::new(pid).unwrap(),
                0x50_0000,
                descs,
                Start::default(),
            );
            (proc, fd_data, fd_shared, fd_ro, fd_noexec)
        };
        let (mut proc_a, fd_data_a, fd_shared_a, fd_ro_a, fd_noexec_a) = make_proc(1);
        let (mut proc_b, fd_data_b, fd_shared_b, fd_ro_b, _fd_noexec_b) = make_proc(2);

        const SYS_MMAP: u64 = 9;
        const SYS_MPROTECT: u64 = 10;
        const SYS_MSYNC: u64 = 26;
        const SYS_MADVISE: u64 = 28;
        const SYS_FTRUNCATE: u64 = 77;
        const PROT_READ: u64 = 1;
        const PROT_RW: u64 = 3;
        const PROT_RX: u64 = 5;
        const MAP_SHARED: u64 = 0x01;
        const MAP_PRIVATE: u64 = 0x02;
        const MS_SYNC: u64 = 4;
        const MADV_DONTNEED: u64 = 4;
        const MADV_DONTFORK: u64 = 10;
        const MADV_GUARD_INSTALL: u64 = 102;
        const EACCES_NEG: u64 = (-13i64) as u64;

        let run_syscall = |proc: &mut Process<MiniRes>,
                           space: &Arc<NativeSpace<DummyTables>>,
                           shared_mem: &Arc<Mutex<SharedMemoryTable>>,
                           number: u64,
                           arguments: [u64; 6]|
         -> u64 {
            let maps = proc.maps_source();
            let mut memory = LinuxMemory {
                space: &**space,
                user,
                stack_growth: None,
                shared_mem: Some(&**shared_mem),
                shared_files: Some(container.shared_files()),
                swap: None,
                backing: MiniBacking {
                    space,
                    shared_mem,
                    container: &container,
                    maps,
                },
            };
            let mut host = MiniHost {
                container: &container,
                shared_mem,
                space,
                payer: &payer,
            };
            let mut thread = MiniThread;
            match poll_ready(dispatch(
                proc,
                syscall::Call { number, arguments },
                &mut memory,
                &mut thread,
                &mut host,
            )) {
                ControlFlow::Continue(syscall::SyscallOutcome::Return(v)) => v,
                other => panic!("unexpected syscall outcome: {other:?}"),
            }
        };

        // 1. Demand-paged MAP_PRIVATE: mapping 7 pages of a 4.1-page file commits ZERO frames!
        let priv_a = run_syscall(
            &mut proc_a,
            &space_a,
            &shared_mem_a,
            SYS_MMAP,
            [0x100_0000, 7 * page, PROT_RW, MAP_PRIVATE, fd_data_a, 0],
        );
        let priv_b = run_syscall(
            &mut proc_b,
            &space_b,
            &shared_mem_b,
            SYS_MMAP,
            [0x100_0000, 7 * page, PROT_RW, MAP_PRIVATE, fd_data_b, 0],
        );
        assert_eq!(priv_a, 0x100_0000);
        assert_eq!(priv_b, 0x100_0000);
        assert_eq!(
            space_a.resident_bytes(),
            0,
            "MAP_PRIVATE must not eagerly commit frames"
        );
        assert_eq!(
            space_b.resident_bytes(),
            0,
            "MAP_PRIVATE must not eagerly commit frames"
        );

        // 2. Fault page 0 read-only in both processes: both share the exact same
        //    physical frame from FilePageCache; untouched pages 1..3 remain uncommitted.
        let fault_page = |proc: &Process<MiniRes>,
                          space: &Arc<NativeSpace<DummyTables>>,
                          shared_mem: &Arc<Mutex<SharedMemoryTable>>,
                          addr: u64,
                          for_write: bool| {
            let vma = proc.lookup_vma(addr).ok_or(BackingFaultError::NotMapped)?;
            poll_ready(resolve_backing_page_in_container(
                &**space,
                shared_mem,
                &container,
                container.filesystem(),
                &[],
                vma,
                VirtAddr::new(addr as usize),
                for_write,
            ))
        };
        fault_page(&proc_a, &space_a, &shared_mem_a, priv_a, false).expect("fault A p0");
        fault_page(&proc_b, &space_b, &shared_mem_b, priv_b, false).expect("fault B p0");
        let ptr_a0 = space_a
            .resident_frame_ptr(VirtAddr::new(priv_a as usize))
            .expect("p0 resident in A");
        let ptr_b0 = space_b
            .resident_frame_ptr(VirtAddr::new(priv_b as usize))
            .expect("p0 resident in B");
        assert_eq!(
            ptr_a0, ptr_b0,
            "two processes mapping the same file MAP_PRIVATE must share clean FilePageCache physical frame"
        );
        assert_eq!(space_a.resident_bytes(), page);
        assert!(
            space_a
                .resident_frame_ptr(VirtAddr::new((priv_a + page) as usize))
                .is_none()
        );

        // 3. Partial tail page 4 zero-fills past 500 bytes; page 5 beyond EOF -> BackingFaultError::Bus -> SIGBUS.
        fault_page(&proc_a, &space_a, &shared_mem_a, priv_a + 4 * page, false)
            .expect("fault partial tail page 4");
        let mut tail = alloc::vec![0xFFu8; PhysFrame::SIZE];
        space_a
            .read(VirtAddr::new((priv_a + 4 * page) as usize), &mut tail)
            .expect("read tail");
        assert!(tail[..500].iter().all(|&b| b == b'T'));
        assert!(
            tail[500..].iter().all(|&b| b == 0),
            "bytes past EOF must zero-fill"
        );
        assert_eq!(
            fault_page(&proc_a, &space_a, &shared_mem_a, priv_a + 5 * page, false),
            Err(BackingFaultError::Bus),
            "page completely beyond EOF must raise SIGBUS"
        );
        let mut ctx = NativeTestContext {
            entry: VirtAddr::new(0x40_0000),
            stack: VirtAddr::new(0x50_0000),
        };
        let mut mem_a_bus = LinuxMemory {
            space: &*space_a,
            user,
            stack_growth: None,
            shared_mem: Some(&*shared_mem_a),
            shared_files: Some(container.shared_files()),
            swap: None,
            backing: NoBackingResolver,
        };
        assert_eq!(
            poll_ready(proc_a.deliver_bus_fault(priv_a + 5 * page, &mut ctx, &mut mem_a_bus, 0)),
            SignalDelivery::Terminated {
                signal: helios_unix::Signal::SIGBUS,
                core_dumped: true,
            }
        );

        // 4. MAP_PRIVATE write in A triggers COW to a distinct private frame; B & FilePageCache stay clean.
        space_a
            .resolve_fault(VirtAddr::new(priv_a as usize), PageFlags::WRITE)
            .expect("COW write fault on A p0");
        space_a
            .write(VirtAddr::new(priv_a as usize), b"PRIVATE-WRITE-A!")
            .expect("write A p0");
        let ptr_a0_cow = space_a
            .resident_frame_ptr(VirtAddr::new(priv_a as usize))
            .expect("A p0 resident after COW");
        assert_ne!(
            ptr_a0_cow, ptr_b0,
            "COW write must allocate a process-private frame"
        );
        let mut probe_b = [0u8; 16];
        space_b
            .read(VirtAddr::new(priv_b as usize), &mut probe_b)
            .expect("read B p0");
        assert_eq!(
            &probe_b, &[b'A'; 16],
            "B must still observe unmodified clean bytes"
        );

        // 5. MADV_DONTNEED on MAP_PRIVATE drops private frame immediately and next fault reloads shared clean frame!
        assert_eq!(
            run_syscall(
                &mut proc_a,
                &space_a,
                &shared_mem_a,
                SYS_MADVISE,
                [priv_a, page, MADV_DONTNEED, 0, 0, 0],
            ),
            0
        );
        assert!(
            space_a
                .resident_frame_ptr(VirtAddr::new(priv_a as usize))
                .is_none(),
            "MADV_DONTNEED on demand-paged MAP_PRIVATE discards without eager reload"
        );
        fault_page(&proc_a, &space_a, &shared_mem_a, priv_a, false)
            .expect("re-fault after MADV_DONTNEED");
        assert_eq!(
            space_a.resident_frame_ptr(VirtAddr::new(priv_a as usize)),
            Some(ptr_b0),
            "re-faulted page after MADV_DONTNEED shares clean FilePageCache frame again"
        );
        let mut probe_a = [0u8; 16];
        space_a
            .read(VirtAddr::new(priv_a as usize), &mut probe_a)
            .expect("read A p0 after MADV_DONTNEED");
        assert_eq!(&probe_a, &[b'A'; 16]);

        // 6. MADV_GUARD_INSTALL returns EINVAL on file-backed mappings (Linux v6.12)
        //    and installs guards on private anonymous mappings; MADV_DONTFORK is recorded.
        const EINVAL_NEG: u64 = (-22i64) as u64;
        const MAP_ANONYMOUS: u64 = 0x20;
        assert_eq!(
            run_syscall(
                &mut proc_a,
                &space_a,
                &shared_mem_a,
                SYS_MADVISE,
                [priv_a + 2 * page, page, MADV_GUARD_INSTALL, 0, 0, 0],
            ),
            EINVAL_NEG,
            "MADV_GUARD_INSTALL on file-backed VMA must return EINVAL per Linux v6.12"
        );
        let anon_a = run_syscall(
            &mut proc_a,
            &space_a,
            &shared_mem_a,
            SYS_MMAP,
            [
                0x180_0000,
                2 * page,
                PROT_RW,
                MAP_PRIVATE | MAP_ANONYMOUS,
                u64::MAX,
                0,
            ],
        );
        assert_eq!(anon_a, 0x180_0000);
        assert_eq!(
            run_syscall(
                &mut proc_a,
                &space_a,
                &shared_mem_a,
                SYS_MADVISE,
                [anon_a + page, page, MADV_GUARD_INSTALL, 0, 0, 0],
            ),
            0
        );
        assert_eq!(
            space_a.resolve_fault(VirtAddr::new((anon_a + page) as usize), PageFlags::READ),
            Err(NativeError::NotMapped),
            "MADV_GUARD_INSTALL guard page must fault with NotMapped"
        );
        assert_eq!(
            run_syscall(
                &mut proc_a,
                &space_a,
                &shared_mem_a,
                SYS_MADVISE,
                [priv_a + 3 * page, page, MADV_DONTFORK, 0, 0, 0],
            ),
            0
        );

        // 7. Read-only mount MAP_SHARED | PROT_READ shares exact FilePageCache physical frames with zero eager commit.
        let ro_a = run_syscall(
            &mut proc_a,
            &space_a,
            &shared_mem_a,
            SYS_MMAP,
            [0x200_0000, 4 * page, PROT_READ, MAP_SHARED, fd_ro_a, 0],
        );
        let ro_b = run_syscall(
            &mut proc_b,
            &space_b,
            &shared_mem_b,
            SYS_MMAP,
            [0x200_0000, 4 * page, PROT_READ, MAP_SHARED, fd_ro_b, 0],
        );
        assert_eq!(ro_a, 0x200_0000);
        assert_eq!(ro_b, 0x200_0000);
        assert!(
            space_a
                .resident_frame_ptr(VirtAddr::new(ro_a as usize))
                .is_none()
        );
        fault_page(&proc_a, &space_a, &shared_mem_a, ro_a, false).expect("fault ro A");
        fault_page(&proc_b, &space_b, &shared_mem_b, ro_b, false).expect("fault ro B");
        assert_eq!(
            space_a.resident_frame_ptr(VirtAddr::new(ro_a as usize)),
            space_b.resident_frame_ptr(VirtAddr::new(ro_b as usize)),
            "read-only mount MAP_SHARED must share exact immutable FilePageCache frame"
        );

        // 8. Writable MAP_SHARED: zero eager commit, cross-process write visibility,
        //    concurrent write(2) coherence + msync dirty-run writeback, and ftruncate -> SIGBUS.
        let sh_a = run_syscall(
            &mut proc_a,
            &space_a,
            &shared_mem_a,
            SYS_MMAP,
            [0x300_0000, 2 * page, PROT_RW, MAP_SHARED, fd_shared_a, 0],
        );
        let sh_b = run_syscall(
            &mut proc_b,
            &space_b,
            &shared_mem_b,
            SYS_MMAP,
            [0x300_0000, 2 * page, PROT_RW, MAP_SHARED, fd_shared_b, 0],
        );
        assert_eq!(sh_a, 0x300_0000);
        assert_eq!(sh_b, 0x300_0000);
        assert!(
            space_a
                .resident_frame_ptr(VirtAddr::new(sh_a as usize))
                .is_none()
        );
        assert!(
            space_b
                .resident_frame_ptr(VirtAddr::new(sh_b as usize))
                .is_none()
        );

        fault_page(&proc_a, &space_a, &shared_mem_a, sh_a, true).expect("fault sh_a p0");
        fault_page(&proc_b, &space_b, &shared_mem_b, sh_b, false).expect("fault sh_b p0");
        space_a
            .write(VirtAddr::new(sh_a as usize), b"MMAP-SHARED-DIRT")
            .expect("write sh_a");
        let mut sh_seen = [0u8; 16];
        space_b
            .read(VirtAddr::new(sh_b as usize), &mut sh_seen)
            .expect("read sh_b");
        assert_eq!(&sh_seen, b"MMAP-SHARED-DIRT");

        // Concurrent write(2) updates [2048..2064] and invalidates FilePageCache.
        let sh_desc = open_container_desc("/shared.bin", true);
        let landed = poll_ready(container.filesystem().write_at(
            &sh_desc.path,
            WritePosition::At(2048),
            b"CONCURRENT-WRITE",
            &creds,
            0,
            &payer,
        ))
        .expect("concurrent write_at");
        assert_eq!(landed.len, 16);
        let sh_id = sh_desc.identity.expect("shared.bin identity");
        container.shared_files().apply_file_write(
            sh_id.domain().raw(),
            sh_id.local(),
            2048,
            b"CONCURRENT-WRITE",
        );

        // msync(MS_SYNC) flushes only the MAP_SHARED dirty run [0..16] without clobbering [2048..2064].
        assert_eq!(
            run_syscall(
                &mut proc_a,
                &space_a,
                &shared_mem_a,
                SYS_MSYNC,
                [sh_a, 2 * page, MS_SYNC, 0, 0, 0],
            ),
            0
        );
        let flushed_head = poll_ready(container.filesystem().read_at("/shared.bin", 0, 16))
            .expect("read head after msync");
        let flushed_mid = poll_ready(container.filesystem().read_at("/shared.bin", 2048, 16))
            .expect("read mid after msync");
        assert_eq!(&flushed_head[..], b"MMAP-SHARED-DIRT");
        assert_eq!(&flushed_mid[..], b"CONCURRENT-WRITE");

        // ftruncate(fd_shared, 4096) invalidates page 1 -> next access raises SIGBUS.
        fault_page(&proc_a, &space_a, &shared_mem_a, sh_a + page, false)
            .expect("fault sh_a p1 before truncate");
        assert_eq!(
            run_syscall(
                &mut proc_a,
                &space_a,
                &shared_mem_a,
                SYS_FTRUNCATE,
                [fd_shared_a, page, 0, 0, 0, 0],
            ),
            0
        );
        assert!(
            space_a
                .resident_frame_ptr(VirtAddr::new((sh_a + page) as usize))
                .is_none(),
            "ftruncate must discard mapped MAP_SHARED page beyond new EOF"
        );
        assert_eq!(
            fault_page(&proc_a, &space_a, &shared_mem_a, sh_a + page, false),
            Err(BackingFaultError::Bus),
            "accessing truncated page beyond EOF must raise SIGBUS"
        );

        // 9. Authority check: /noexec mount denies PROT_EXEC mmap with EPERM
        //    and mprotect(PROT_EXEC) with EACCES per Linux do_mmap/do_mprotect_pkey.
        const EPERM_NEG: u64 = (-1i64) as u64;
        assert_eq!(
            run_syscall(
                &mut proc_a,
                &space_a,
                &shared_mem_a,
                SYS_MMAP,
                [0x400_0000, page, PROT_RX, MAP_PRIVATE, fd_noexec_a, 0],
            ),
            EPERM_NEG
        );
        let noexec_ro = run_syscall(
            &mut proc_a,
            &space_a,
            &shared_mem_a,
            SYS_MMAP,
            [0x400_0000, page, PROT_READ, MAP_PRIVATE, fd_noexec_a, 0],
        );
        assert_eq!(noexec_ro, 0x400_0000);
        assert_eq!(
            run_syscall(
                &mut proc_a,
                &space_a,
                &shared_mem_a,
                SYS_MPROTECT,
                [noexec_ro, page, PROT_RX, 0, 0, 0],
            ),
            EACCES_NEG
        );

        container.page_cache().clear();
    }

    #[test]
    fn demand_paged_elf_pt_load_and_interp_share_frames_zero_fill_bss_and_cow_data() {
        use helios_hal::fs::{
            FileSystem as _, FilledWrite as _, FsPath, OpenFlags, PreparedWrite as _, WritePosition,
        };
        use helios_linux::syscall::{Credentials, UtsField};

        use crate::linux_container::{
            ContainerConfig, ContainerId, ContainerMountSharing, ContainerMountSpec, LinuxContainer,
        };
        use crate::test_support::{UnsupportedStorage, test_root_entropy};
        use crate::vfs::{BOOT_DEVICE, MountTable, Namespace, SharedOwner};
        use crate::{
            BootFs, DirectoryAuthorityRights, EmbeddedBootFs, ProcessAuthority, StoragePayer,
        };

        ensure_pool();
        let page = PhysFrame::SIZE as u64;
        let payer = StoragePayer::for_test();

        let mut main_elf = alloc::vec![0u8; 3 * PhysFrame::SIZE];
        let interp_path = b"/lib/ld-demand.so\0";
        main_elf[0x300..0x300 + interp_path.len()].copy_from_slice(interp_path);
        main_elf[0x1000..0x2000].fill(0xC3);
        main_elf[0x2000..0x2200].fill(0xAB);
        main_elf[0x2200..0x3000].fill(0xDD);

        let push_phdr = |buf: &mut Vec<[u8; 56]>,
                         p_type: u32,
                         p_flags: u32,
                         p_offset: u64,
                         p_vaddr: u64,
                         p_filesz: u64,
                         p_memsz: u64,
                         p_align: u64| {
            let mut h = [0u8; 56];
            h[0..4].copy_from_slice(&p_type.to_le_bytes());
            h[4..8].copy_from_slice(&p_flags.to_le_bytes());
            h[8..16].copy_from_slice(&p_offset.to_le_bytes());
            h[16..24].copy_from_slice(&p_vaddr.to_le_bytes());
            h[24..32].copy_from_slice(&p_vaddr.to_le_bytes());
            h[32..40].copy_from_slice(&p_filesz.to_le_bytes());
            h[40..48].copy_from_slice(&p_memsz.to_le_bytes());
            h[48..56].copy_from_slice(&p_align.to_le_bytes());
            buf.push(h);
        };
        let mut phdrs = Vec::new();
        push_phdr(
            &mut phdrs,
            3, /* PT_INTERP */
            4,
            0x300,
            0x300,
            interp_path.len() as u64,
            interp_path.len() as u64,
            1,
        );
        push_phdr(&mut phdrs, 1, 5, 0, 0, 2 * page, 2 * page, page);
        push_phdr(&mut phdrs, 1, 6, 2 * page, 3 * page, 512, 2 * page, page);

        main_elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        main_elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        main_elf[18..20].copy_from_slice(&Abi::X86_64.elf_machine().to_le_bytes());
        main_elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        main_elf[24..32].copy_from_slice(&0x1000u64.to_le_bytes()); // entry
        main_elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        main_elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        main_elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        main_elf[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
        for (i, h) in phdrs.iter().enumerate() {
            main_elf[64 + i * 56..64 + (i + 1) * 56].copy_from_slice(h);
        }

        // Build a 2-page ET_DYN interpreter with full-page RO/RX .text so both
        // processes share its clean FilePageCache physical frames directly.
        let mut interp_elf = alloc::vec![0u8; 2 * PhysFrame::SIZE];
        interp_elf[0x1000..0x2000].fill(0x90);
        let mut interp_phdrs = Vec::new();
        push_phdr(&mut interp_phdrs, 1, 5, 0, 0, 2 * page, 2 * page, page);
        interp_elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        interp_elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        interp_elf[18..20].copy_from_slice(&Abi::X86_64.elf_machine().to_le_bytes());
        interp_elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        interp_elf[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        interp_elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        interp_elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        interp_elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        interp_elf[56..58].copy_from_slice(&(interp_phdrs.len() as u16).to_le_bytes());
        interp_elf[64..64 + 56].copy_from_slice(&interp_phdrs[0]);

        let boot_fs = BootFs::new(EmbeddedBootFs::new(&[], &[]), BOOT_DEVICE);
        let host_ns = Namespace::<UnsupportedStorage>::new(MountTable::new(boot_fs, 8));
        let root_fs = host_ns.resolve("/").expect("resolve host root");
        poll_ready(async {
            for dir in ["root", "root/bin", "root/lib"] {
                root_fs
                    .fs()
                    .create_directory(FsPath::new(dir).expect("dir"), 0, &payer)
                    .await
                    .expect("mkdir");
            }
            for (rel, bytes) in [
                ("root/bin/app", main_elf.as_slice()),
                ("root/lib/ld-demand.so", interp_elf.as_slice()),
            ] {
                let path = FsPath::new(rel).expect("path");
                root_fs
                    .fs()
                    .open(path, OpenFlags::CREATE | OpenFlags::TRUNCATE, 0, &payer)
                    .await
                    .expect("create elf");
                let prep = root_fs
                    .fs()
                    .prepare_write(path, WritePosition::At(0), bytes.len(), 0, &payer)
                    .await
                    .expect("prep elf write");
                prep.fill(|off, dst| dst.copy_from_slice(&bytes[off..off + dst.len()]))
                    .submit()
                    .await
                    .expect("submit elf write");
            }
        });

        let root_auth = ProcessAuthority::root();
        let container = Arc::new(
            poll_ready(LinuxContainer::create(
                ContainerId::new(core::num::NonZeroU64::new(11).unwrap()),
                &root_auth,
                &host_ns,
                ProcessAuthority::root(),
                ContainerConfig {
                    root: ContainerMountSpec {
                        source_path: String::from("/root"),
                        target_path: String::from("/"),
                        rights: DirectoryAuthorityRights::READ | DirectoryAuthorityRights::EXECUTE,
                        sharing: ContainerMountSharing::Shared,
                    },
                    mounts: Vec::new(),
                    shared_owner: SharedOwner { uid: 0, gid: 0 },
                    credentials: Credentials::root(),
                    hostname: UtsField::from_bytes(b"elf-demand").unwrap(),
                    domainname: UtsField::from_bytes(b"").unwrap(),
                    socket_bridges: Vec::new(),
                },
            ))
            .expect("create elf container"),
        );

        let cpu = NativeTestCpu {
            isa: helios_hal::native::InstructionSet::X86_64,
            user_end: 1usize << 32,
        };
        let entropy = test_root_entropy();
        let creds = Credentials::root();

        let (exec_path, exec_desc, exec_size, exec_head) = poll_ready(
            container
                .filesystem()
                .open_executable_at("/", "/bin/app", &creds),
        )
        .expect("open executable");
        assert_eq!(exec_size, main_elf.len() as u64);
        assert!(exec_head.len() <= PhysFrame::SIZE);

        let loaded = poll_ready(LinuxExecutable::load_file_in_container(
            &cpu,
            &container,
            "/",
            exec_desc,
            exec_size,
            exec_head,
            Some(exec_path),
            &creds,
        ))
        .expect("load demand ELF");

        type ElfTestRes = LinuxResources<crate::test_support::TestNetworkService, crate::NoVsock>;
        let map_proc = |pid: u32| {
            let mapped = poll_ready(map_linux_image(
                &cpu,
                &entropy,
                container.filesystem(),
                &loaded,
                &[String::from("/bin/app")],
                &[],
                &creds,
                false,
            ))
            .expect("map demand ELF");
            let proc = Process::<ElfTestRes>::new(
                Abi::X86_64,
                NonZeroU32::new(pid).unwrap(),
                mapped.program_break,
            );
            for vma in &mapped.initial_vmas {
                proc.register_private_file_vma(
                    vma.start,
                    vma.len,
                    vma.file.clone(),
                    vma.file_offset,
                    vma.file_limit,
                    vma.may_exec,
                    vma.writable,
                );
            }
            (mapped, proc)
        };

        let (mapped_a, proc_a) = map_proc(1);
        let (mapped_b, proc_b) = map_proc(2);
        let shared_mem_a = Mutex::new(SharedMemoryTable::new());
        let shared_mem_b = Mutex::new(SharedMemoryTable::new());

        let main_text_base = mapped_a
            .maps
            .iter()
            .find(|m| m.pathname == "/bin/app" && m.executable)
            .expect("main .text map")
            .start;
        let main_data_base = mapped_a
            .maps
            .iter()
            .find(|m| m.pathname == "/bin/app" && m.writable)
            .expect("main .data map")
            .start;
        let main_bss_page = main_data_base + page;
        let interp_base = mapped_a
            .maps
            .iter()
            .find(|m| m.pathname == "[interp]")
            .expect("interp map")
            .start;

        // 1. Immediately after exec, zero ELF / interpreter pages are committed!
        for addr in [
            main_text_base,
            main_text_base + page,
            main_data_base,
            main_bss_page,
            interp_base,
        ] {
            assert!(
                mapped_a
                    .space
                    .resident_frame_ptr(VirtAddr::new(addr as usize))
                    .is_none(),
                "ELF page at {addr:#x} must remain uncommitted until touched"
            );
        }

        // 2. Fault .text page 1 and interpreter page 0 in both A and B -> exact physical frame sharing!
        let fault_elf = |proc: &Process<ElfTestRes>,
                         space: &NativeSpace<DummyTables>,
                         sm: &Mutex<SharedMemoryTable>,
                         addr: u64,
                         for_write: bool| {
            let vma = proc.lookup_vma(addr).expect("ELF VMA exists");
            poll_ready(resolve_backing_page_in_container(
                space,
                sm,
                &container,
                container.filesystem(),
                &[],
                vma,
                VirtAddr::new(addr as usize),
                for_write,
            ))
            .expect("fault ELF page")
        };
        fault_elf(
            &proc_a,
            &mapped_a.space,
            &shared_mem_a,
            main_text_base + page,
            false,
        );
        fault_elf(
            &proc_b,
            &mapped_b.space,
            &shared_mem_b,
            main_text_base + page,
            false,
        );
        assert_eq!(
            mapped_a
                .space
                .resident_frame_ptr(VirtAddr::new((main_text_base + page) as usize)),
            mapped_b
                .space
                .resident_frame_ptr(VirtAddr::new((main_text_base + page) as usize)),
            "two processes executing the same ELF must share .text physical frames"
        );
        assert!(
            mapped_a
                .space
                .resident_frame_ptr(VirtAddr::new(main_text_base as usize))
                .is_none()
        );
        let mut text_byte = [0u8; 4];
        mapped_a
            .space
            .read(
                VirtAddr::new((main_text_base + page) as usize),
                &mut text_byte,
            )
            .expect("read .text");
        assert_eq!(text_byte, [0xC3; 4]);

        fault_elf(&proc_a, &mapped_a.space, &shared_mem_a, interp_base, false);
        fault_elf(&proc_b, &mapped_b.space, &shared_mem_b, interp_base, false);
        assert_eq!(
            mapped_a
                .space
                .resident_frame_ptr(VirtAddr::new(interp_base as usize)),
            mapped_b
                .space
                .resident_frame_ptr(VirtAddr::new(interp_base as usize)),
            "two processes using the same PT_INTERP must share interpreter physical frames"
        );

        // 3. Partial .data/.bss tail page: first 512 bytes = 0xAB, remaining 3584 bytes = 0x00
        //    (clamped by file_limit despite 0xDD bytes following p_filesz in the ELF file!).
        fault_elf(
            &proc_a,
            &mapped_a.space,
            &shared_mem_a,
            main_data_base,
            false,
        );
        fault_elf(
            &proc_b,
            &mapped_b.space,
            &shared_mem_b,
            main_data_base,
            false,
        );
        let mut data_page = alloc::vec![0xFFu8; PhysFrame::SIZE];
        mapped_a
            .space
            .read(VirtAddr::new(main_data_base as usize), &mut data_page)
            .expect("read .data");
        assert!(data_page[..512].iter().all(|&b| b == 0xAB));
        assert!(
            data_page[512..].iter().all(|&b| b == 0),
            "bytes past p_filesz in partial .data/.bss page must zero-fill even when file continues"
        );

        // 4. Writing .data in A does not affect B.
        mapped_a
            .space
            .write(VirtAddr::new(main_data_base as usize), b"PROC-A-DATA!")
            .expect("write A .data");
        let mut b_head = [0u8; 12];
        mapped_b
            .space
            .read(VirtAddr::new(main_data_base as usize), &mut b_head)
            .expect("read B .data");
        assert_eq!(&b_head, &[0xAB; 12]);

        // 5. Pure anonymous .bss page faults in zero-filled on demand.
        mapped_a
            .space
            .resolve_fault(VirtAddr::new(main_bss_page as usize), PageFlags::READ)
            .expect("fault pure .bss");
        let mut bss_probe = [0xFFu8; 64];
        mapped_a
            .space
            .read(VirtAddr::new(main_bss_page as usize), &mut bss_probe)
            .expect("read .bss");
        assert!(bss_probe.iter().all(|&b| b == 0));

        // 6. Live /proc/<pid>/maps preserves ELF and interpreter pathnames!
        let user = cpu.user_range();
        let live_maps = build_live_proc_maps(
            &*mapped_a.space,
            user,
            &mapped_a.maps,
            &proc_a.maps_source().snapshot(),
        );
        assert!(
            live_maps
                .iter()
                .any(|m| m.start == main_text_base && m.pathname == "/bin/app"),
            "live /proc/maps must preserve /bin/app pathname: {live_maps:?}"
        );
        assert!(
            live_maps
                .iter()
                .any(|m| m.start == interp_base && m.pathname == "[interp]"),
            "live /proc/maps must preserve [interp] pathname: {live_maps:?}"
        );

        container.page_cache().clear();
    }

    #[test]
    fn cross_abi_unix_socket_bridge_transfers_bytes_and_attenuated_shared_buffers() {
        use crate::test_support::UnsupportedStorage;
        use crate::{
            BOOT_DEVICE, BootFs, ContainerConfig, ContainerId, ContainerMountSharing,
            ContainerMountSpec, EmbeddedBootFs, GuestIsa, LinuxContainer, MountTable, Namespace,
            SharedOwner,
        };
        use helios_hal::cpu::ProcessorId;
        use helios_hal::watchdog::ProgressCounter;
        use helios_linux::syscall::{Credentials, UtsField};

        let _pool_turn = crate::memory::test_pool::serialise();

        // Set up a Wasm-side IPC listener and grant its connector to a Linux
        // container at `/run/wayland-0`.
        let (listener, connector) = crate::ipc_listener(8);

        let boot_fs = BootFs::new(EmbeddedBootFs::new(&[], &[]), BOOT_DEVICE);
        let host_ns = Namespace::<UnsupportedStorage>::new(MountTable::new(boot_fs, 8));
        let root_auth = ProcessAuthority::root();

        let container = Arc::new(
            poll_ready(LinuxContainer::create(
                ContainerId::new(core::num::NonZeroU64::new(42).unwrap()),
                &root_auth,
                &host_ns,
                ProcessAuthority::root(),
                ContainerConfig {
                    root: ContainerMountSpec {
                        source_path: String::from("/"),
                        target_path: String::from("/"),
                        rights: DirectoryAuthorityRights::READ
                            | DirectoryAuthorityRights::WRITE
                            | DirectoryAuthorityRights::EXECUTE,
                        sharing: ContainerMountSharing::Shared,
                    },
                    mounts: Vec::new(),
                    shared_owner: SharedOwner { uid: 0, gid: 0 },
                    credentials: Credentials::root(),
                    hostname: UtsField::from_bytes(b"bridge-box").unwrap(),
                    domainname: UtsField::from_bytes(b"").unwrap(),
                    socket_bridges: alloc::vec![crate::ContainerSocketBridge {
                        path: String::from("/run/wayland-0"),
                        connector,
                    }],
                },
            ))
            .expect("create container with socket bridge"),
        );

        let cpu = NativeTestCpu {
            isa: helios_hal::native::InstructionSet::X86_64,
            user_end: 1usize << 32,
        };
        let executor = crate::Executor::new(
            crate::ExecutorGroup::new(crate::test_support::single_node_pool(1)),
            ProgressCounter::new(),
            ProcessorId::new(0),
        );
        let spawner = executor.spawner(cpu.clone());
        let timer = executor.timer(cpu.clone());
        let runtime_state: HostRuntimeState<
            NativeTestCpu,
            crate::test_support::TestNetworkService,
            UnsupportedStorage,
            crate::NoVsock,
        > = crate::RuntimeState::new(
            cpu.timebase(),
            1,
            0,
            crate::BootPayload::for_tests(),
            GuestIsa::for_build_target(
                crate::test_support::TestCpu::with_entropy(0).native_feature_probe(),
            ),
        );
        runtime_state.install_root_entropy(triomphe::Arc::new(
            crate::RootEntropy::from_platform(
                &cpu,
                None,
                None,
                crate::MachineGeneration::new(None),
            )
            .expect("test CPU has entropy"),
        ));
        let instance_registry = crate::InstanceRegistry::new();
        let launched_instance = instance_registry.register("linux-bridge-client", 1);
        let instance_id = launched_instance.id();
        let instance_spawner =
            spawner.instance_spawner(crate::TaskFunding::Instance, &launched_instance);

        let space = Arc::new(cpu.create_space().expect("create test space"));
        let user = cpu.user_range();
        let native_spaces = crate::NativeSpaceRegistry::new();
        let swap_registration = Arc::new(native_spaces.register(
            Arc::clone(&space),
            crate::MemoryOwner::new(instance_id.raw()),
            0,
        ));

        let pid = NonZeroU32::new(7).unwrap();
        let mut process = Process::<
            LinuxResources<crate::test_support::TestNetworkService, crate::NoVsock>,
        >::new(Abi::X86_64, pid, 0x10_0000);

        let exec_context = ProgramExecContext {
            cpu: cpu.clone(),
            timer: timer.clone(),
            spawner: spawner.clone(),
            runtime_state: runtime_state.clone(),
            instance_registry,
            parent_instance_id: None,
            read_serial: |_, _| {},
            write_serial: crate::DebugSerialWriter::of::<super::test_store::DiscardPort>(),
        };
        let output_mode = OutputMode::Serial;
        let tty = LinuxTtyState::new(&root_auth, &output_mode, instance_id);
        let shared = Arc::new(LinuxShared {
            cpu: cpu.clone(),
            timer,
            spawner: instance_spawner,
            runtime_state: runtime_state.clone(),
            exec_runtime: LinuxExecRuntime {
                exec_context,
                native_spaces,
                wasm: None,
            },
            read_serial: |_, _| {},
            write_serial: crate::DebugSerialWriter::of::<super::test_store::DiscardPort>(),
            output_mode,
            launched_instance,
            signal_state: WasixSignalState::new(),
            container: Arc::clone(&container),
            namespaces: container.namespaces_root().root_set(),
            user_ns_handle: process.user_ns_handle(),
            pid_chain: process.pid_chain().to_vec(),
            proc_entries: alloc::vec![(container.proc_registry().clone(), pid.get(), 0)],
            unix_sockets: LinuxUnixSocketRegistry::new(),
            grants: LinuxGrants::derive(&root_auth),
            pid,
            ppid: 0,
            exe_path: String::from("/bin/client"),
            argv: alloc::vec![String::from("/bin/client")],
            env: Vec::new(),
            auxv: Vec::new(),
            cwd_handle: process.cwd_handle(),
            descriptors_handle: process.descriptors_handle(),
            credentials_handle: process.credentials_handle(),
            maps_source: process.maps_source(),
            proc_signals: process.process_signals(),
            tty: spin::Mutex::new(tty),
            serial_peek: spin::Mutex::new(Vec::new()),
            clock: spin::Mutex::new(crate::KernelClock::new(cpu.clone(), runtime_state)),
            abi: Abi::X86_64,
            registers: Abi::X86_64.system_call_registers(),
            user,
            stack_top: 0x80_0000,
            stack_base: 0x70_0000,
            image_end: 0x10_0000,
            sigreturn_trampoline: 0,
            maps: spin::Mutex::new(Vec::new()),
            space: Arc::clone(&space),
            swap_registration,
            shared_mem: Arc::new(spin::Mutex::new(SharedMemoryTable::new())),
            process_cpu_ticks: AtomicU64::new(0),
            process_sys_ticks: AtomicU64::new(0),
            peak_rss_kib: AtomicU64::new(0),
            syslog_cursor: spin::Mutex::new(0),
            syslog_clear_after: AtomicU64::new(0),
            fatal_error: spin::Mutex::new(None),
            exec_handoff: spin::Mutex::new(None),
            running_tasks: AtomicUsize::new(0),
            tasks_drained: helios_sync::Notify::new(),
        });
        let mut platform = LinuxThreadPlatform::new(Arc::clone(&shared), pid);
        let mut thread = DummyThread;

        // Map a 64 KiB scratch buffer in guest memory for syscall arguments.
        let scratch = 0x20_0000u64;
        space
            .map(
                VirtRange::new(VirtAddr::new(scratch as usize), 16 * PhysFrame::SIZE),
                &[],
                PageFlags::READ | PageFlags::WRITE,
            )
            .expect("map scratch");

        // x86-64 Linux syscall numbers.
        const SYS_READ: u64 = 0;
        const SYS_WRITE: u64 = 1;
        const SYS_CLOSE: u64 = 3;
        const SYS_POLL: u64 = 7;
        const SYS_MMAP: u64 = 9;
        const SYS_PREAD64: u64 = 17;
        const SYS_SOCKET: u64 = 41;
        const SYS_CONNECT: u64 = 42;
        const SYS_SENDMSG: u64 = 46;
        const SYS_RECVMSG: u64 = 47;
        const SYS_GETPEERNAME: u64 = 52;
        const SYS_GETSOCKOPT: u64 = 55;
        const SYS_FCNTL: u64 = 72;
        const SYS_OPENAT: u64 = 257;
        const SYS_PIPE2: u64 = 293;
        const SYS_PRLIMIT64: u64 = 302;
        const SYS_MEMFD_CREATE: u64 = 319;

        const AF_UNIX: u64 = 1;
        const SOCK_STREAM: u64 = 1;
        const SOCK_DGRAM: u64 = 2;
        const SOL_SOCKET: u64 = 1;
        const SO_TYPE: u64 = 3;
        const SO_PEERCRED: u64 = 17;
        const SO_DOMAIN: u64 = 39;
        const SCM_RIGHTS: i32 = 1;
        const MSG_CTRUNC: u32 = 0x08;
        const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;
        const F_GETFD: u64 = 1;
        const FD_CLOEXEC: u64 = 1;
        const F_ADD_SEALS: u64 = 1033;
        const F_GET_SEALS: u64 = 1034;
        const F_SEAL_SEAL: u32 = 0x0001;
        const F_SEAL_SHRINK: u32 = 0x0002;
        const F_SEAL_GROW: u32 = 0x0004;
        const F_SEAL_WRITE: u32 = 0x0008;
        const F_SEAL_FUTURE_WRITE: u32 = 0x0010;
        const MFD_CLOEXEC: u64 = 0x0001;
        const MFD_ALLOW_SEALING: u64 = 0x0002;
        const AT_FDCWD: u64 = (-100i64) as u64;
        const O_RDONLY: u64 = 0;
        const O_CLOEXEC: u64 = 0o200_0000;
        const PROT_READ: u64 = 1;
        const PROT_WRITE: u64 = 2;
        const MAP_SHARED: u64 = 1;
        const RLIMIT_NOFILE: u64 = 7;
        const POLLIN: i16 = 0x0001;
        const POLLHUP: i16 = 0x0010;
        const POLLRDHUP: i16 = 0x2000;

        let neg = |errno: u64| errno.wrapping_neg();
        let dispatch_sys = |proc: &mut Process<
            LinuxResources<crate::test_support::TestNetworkService, crate::NoVsock>,
        >,
                            plat: &mut LinuxThreadPlatform<
            NativeTestCpu,
            crate::test_support::TestNetworkService,
            crate::test_support::UnsupportedStorage,
            crate::NoVsock,
            NativeSpace<DummyTables>,
        >,
                            thr: &mut DummyThread,
                            number: u64,
                            arguments: [u64; 6]|
         -> u64 {
            let mut memory = shared.linux_memory(None);
            match poll_ready(syscall::dispatch(
                proc,
                Call { number, arguments },
                &mut memory,
                thr,
                plat,
            )) {
                ControlFlow::Continue(SyscallOutcome::Return(value)) => value,
                other => panic!("unexpected syscall outcome for #{number}: {other:?}"),
            }
        };

        let write_mem = |addr: u64, bytes: &[u8]| {
            space
                .write(VirtAddr::new(addr as usize), bytes)
                .expect("write test guest memory");
        };
        let read_mem = |addr: u64, len: usize| -> Vec<u8> {
            let mut buf = alloc::vec![0u8; len];
            space
                .read(VirtAddr::new(addr as usize), &mut buf)
                .expect("read test guest memory");
            buf
        };
        let write_sockaddr_un = |addr: u64, path: &[u8]| -> u64 {
            let mut raw = alloc::vec![0u8; 2 + path.len() + 1];
            raw[0..2].copy_from_slice(&(AF_UNIX as u16).to_le_bytes());
            raw[2..2 + path.len()].copy_from_slice(path);
            write_mem(addr, &raw);
            raw.len() as u64
        };

        // 1. Non-stream socket type is rejected with EPROTOTYPE.
        let dgram_fd = dispatch_sys(
            &mut process,
            &mut platform,
            &mut thread,
            SYS_SOCKET,
            [AF_UNIX, SOCK_DGRAM, 0, 0, 0, 0],
        );
        assert!((dgram_fd as i64) >= 0);
        let sa_addr = scratch;
        let sa_len = write_sockaddr_un(sa_addr, b"/run/wayland-0");
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_CONNECT,
                [dgram_fd, sa_addr, sa_len, 0, 0, 0],
            ),
            neg(91), // EPROTOTYPE
        );
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_CLOSE,
                [dgram_fd, 0, 0, 0, 0, 0],
            ),
            0
        );

        // 2. Ungranted paths and abstract sockets are refused.
        let sock_fd = dispatch_sys(
            &mut process,
            &mut platform,
            &mut thread,
            SYS_SOCKET,
            [AF_UNIX, SOCK_STREAM, 0, 0, 0, 0],
        );
        assert!((sock_fd as i64) >= 0);

        let ungranted_len = write_sockaddr_un(sa_addr, b"/run/ungranted-service");
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_CONNECT,
                [sock_fd, sa_addr, ungranted_len, 0, 0, 0],
            ),
            neg(2), // ENOENT
        );

        let abstract_len = write_sockaddr_un(sa_addr, b"\0wayland-0");
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_CONNECT,
                [sock_fd, sa_addr, abstract_len, 0, 0, 0],
            ),
            neg(111), // ECONNREFUSED
        );

        // 3. Connect to granted bridge with unnormalized path; verify peer
        //    inspection and Wasm listener acceptance.
        let norm_len = write_sockaddr_un(sa_addr, b"/run/../run//wayland-0");
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_CONNECT,
                [sock_fd, sa_addr, norm_len, 0, 0, 0],
            ),
            0
        );
        // Duplicate connect on an already-connected bridge returns EISCONN.
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_CONNECT,
                [sock_fd, sa_addr, norm_len, 0, 0, 0],
            ),
            neg(106), // EISCONN
        );

        // getpeername returns normalized `/run/wayland-0`.
        let peer_buf = scratch + 0x100;
        let peer_len_ptr = scratch + 0x200;
        write_mem(peer_len_ptr, &110u32.to_le_bytes());
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_GETPEERNAME,
                [sock_fd, peer_buf, peer_len_ptr, 0, 0, 0],
            ),
            0
        );
        let got_peer_len =
            u32::from_le_bytes(read_mem(peer_len_ptr, 4).try_into().unwrap()) as usize;
        let peer_raw = read_mem(peer_buf, got_peer_len);
        assert_eq!(
            u16::from_le_bytes([peer_raw[0], peer_raw[1]]),
            AF_UNIX as u16
        );
        assert_eq!(&peer_raw[2..], b"/run/wayland-0\0");

        // getsockopt(SO_DOMAIN / SO_TYPE / SO_PEERCRED).
        let opt_val = scratch + 0x220;
        let opt_len = scratch + 0x240;
        write_mem(opt_len, &4u32.to_le_bytes());
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_GETSOCKOPT,
                [sock_fd, SOL_SOCKET, SO_DOMAIN, opt_val, opt_len, 0],
            ),
            0
        );
        assert_eq!(
            i32::from_le_bytes(read_mem(opt_val, 4).try_into().unwrap()),
            AF_UNIX as i32
        );
        write_mem(opt_len, &4u32.to_le_bytes());
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_GETSOCKOPT,
                [sock_fd, SOL_SOCKET, SO_TYPE, opt_val, opt_len, 0],
            ),
            0
        );
        assert_eq!(
            i32::from_le_bytes(read_mem(opt_val, 4).try_into().unwrap()),
            SOCK_STREAM as i32
        );
        write_mem(opt_len, &12u32.to_le_bytes());
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_GETSOCKOPT,
                [sock_fd, SOL_SOCKET, SO_PEERCRED, opt_val, opt_len, 0],
            ),
            0
        );
        assert_eq!(read_mem(opt_val, 12), [0u8; 12]);

        let server = poll_ready(listener.accept())
            .expect("Wasm listener accepts Linux bridge connection")
            .expect("listener stays open");

        // 4. Bidirectional stream bytes + poll(POLLIN) readiness.
        let io_buf = scratch + 0x1000;
        write_mem(io_buf, b"hello-wasm");
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_WRITE,
                [sock_fd, io_buf, 10, 0, 0, 0],
            ),
            10
        );
        let msg = poll_ready(server.recv_message(64))
            .expect("recv succeeds")
            .expect("message present");
        assert_eq!(&msg.bytes[..], b"hello-wasm");
        assert!(msg.attachments.is_empty());

        let pollfd_addr = scratch + 0x300;
        let write_pollfd = |fd: i32, events: i16| {
            let mut raw = [0u8; 8];
            raw[0..4].copy_from_slice(&fd.to_le_bytes());
            raw[4..6].copy_from_slice(&events.to_le_bytes());
            write_mem(pollfd_addr, &raw);
        };
        write_pollfd(sock_fd as i32, POLLIN);
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_POLL,
                [pollfd_addr, 1, 0, 0, 0, 0],
            ),
            0
        );

        poll_ready(server.send_message(b"hello-linux", Vec::new())).expect("Wasm send");
        write_pollfd(sock_fd as i32, POLLIN);
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_POLL,
                [pollfd_addr, 1, 0, 0, 0, 0],
            ),
            1
        );
        let revents = i16::from_le_bytes(read_mem(pollfd_addr + 6, 2).try_into().unwrap());
        assert_ne!(revents & POLLIN, 0);
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_READ,
                [sock_fd, io_buf, 64, 0, 0, 0],
            ),
            11
        );
        assert_eq!(read_mem(io_buf, 11), b"hello-linux");

        // Helper for Linux `sendmsg` with `SCM_RIGHTS` fds.
        let msghdr_addr = scratch + 0x2000;
        let iov_addr = scratch + 0x2100;
        let cmsg_addr = scratch + 0x2200;
        let data_addr = scratch + 0x2400;

        let build_sendmsg = |payload: &[u8], fds: &[i32]| {
            write_mem(data_addr, payload);
            let mut iov = [0u8; 16];
            iov[0..8].copy_from_slice(&data_addr.to_le_bytes());
            iov[8..16].copy_from_slice(&(payload.len() as u64).to_le_bytes());
            write_mem(iov_addr, &iov);

            let cmsg_len = 16 + fds.len() * 4;
            let padded_len = (cmsg_len + 7) & !7;
            let mut cmsg = alloc::vec![0u8; padded_len];
            cmsg[0..8].copy_from_slice(&(cmsg_len as u64).to_le_bytes());
            cmsg[8..12].copy_from_slice(&(SOL_SOCKET as i32).to_le_bytes());
            cmsg[12..16].copy_from_slice(&SCM_RIGHTS.to_le_bytes());
            for (idx, &fd) in fds.iter().enumerate() {
                cmsg[16 + idx * 4..16 + (idx + 1) * 4].copy_from_slice(&fd.to_le_bytes());
            }
            write_mem(cmsg_addr, &cmsg);

            let mut hdr = [0u8; 56];
            hdr[16..24].copy_from_slice(&iov_addr.to_le_bytes());
            hdr[24..32].copy_from_slice(&1u64.to_le_bytes());
            hdr[32..40].copy_from_slice(&cmsg_addr.to_le_bytes());
            hdr[40..48].copy_from_slice(&(padded_len as u64).to_le_bytes());
            write_mem(msghdr_addr, &hdr);
        };

        // 5a. Linux writable `memfd` -> `SCM_RIGHTS` -> Wasm `SharedBuffer` (zero-copy!).
        let name_addr = scratch + 0x400;
        write_mem(name_addr, b"wl-shm\0");
        let mfd_rw = dispatch_sys(
            &mut process,
            &mut platform,
            &mut thread,
            SYS_MEMFD_CREATE,
            [name_addr, MFD_CLOEXEC | MFD_ALLOW_SEALING, 0, 0, 0, 0],
        );
        assert!((mfd_rw as i64) >= 0);
        write_mem(io_buf, b"frame-from-linux");
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_WRITE,
                [mfd_rw, io_buf, 16, 0, 0, 0],
            ),
            16
        );
        build_sendmsg(b"attach-rw", &[mfd_rw as i32]);
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_SENDMSG,
                [sock_fd, msghdr_addr, 0, 0, 0, 0],
            ),
            9
        );
        let msg = poll_ready(server.recv_message(64))
            .expect("recv rw")
            .expect("msg");
        assert_eq!(&msg.bytes[..], b"attach-rw");
        assert_eq!(msg.attachments.len(), 1);
        let crate::IpcAttachment::SharedBuffer(sb_rw) = &msg.attachments[0] else {
            panic!("expected SharedBuffer attachment");
        };
        assert_eq!(
            sb_rw.rights(),
            crate::SharedBufferRights::READ | crate::SharedBufferRights::WRITE
        );
        assert!(!sb_rw.is_write_sealed());
        assert_eq!(sb_rw.len(), 16);
        assert_eq!(sb_rw.read_vec(0, 16).unwrap(), b"frame-from-linux");

        // Wasm mutation is immediately visible to Linux `pread64` on `mfd_rw`.
        sb_rw.write_at(0, b"frame-from-wasm!").unwrap();
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_PREAD64,
                [mfd_rw, io_buf, 16, 0, 0, 0],
            ),
            16
        );
        assert_eq!(read_mem(io_buf, 16), b"frame-from-wasm!");

        // 5b. Linux `F_SEAL_WRITE` memfd attenuates to READ-only write-sealed SharedBuffer.
        write_mem(name_addr, b"sealed-shm\0");
        let mfd_sealed = dispatch_sys(
            &mut process,
            &mut platform,
            &mut thread,
            SYS_MEMFD_CREATE,
            [name_addr, MFD_CLOEXEC | MFD_ALLOW_SEALING, 0, 0, 0, 0],
        );
        assert!((mfd_sealed as i64) >= 0);
        write_mem(io_buf, b"sealed-payload!!");
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_WRITE,
                [mfd_sealed, io_buf, 16, 0, 0, 0],
            ),
            16
        );
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_FCNTL,
                [mfd_sealed, F_ADD_SEALS, u64::from(F_SEAL_WRITE), 0, 0, 0],
            ),
            0
        );
        build_sendmsg(b"attach-sealed", &[mfd_sealed as i32]);
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_SENDMSG,
                [sock_fd, msghdr_addr, 0, 0, 0, 0],
            ),
            13
        );
        let msg = poll_ready(server.recv_message(64))
            .expect("recv sealed")
            .expect("msg");
        assert_eq!(&msg.bytes[..], b"attach-sealed");
        let crate::IpcAttachment::SharedBuffer(sb_sealed) = &msg.attachments[0] else {
            panic!("expected SharedBuffer attachment");
        };
        assert_eq!(sb_sealed.rights(), crate::SharedBufferRights::READ);
        assert!(sb_sealed.is_write_sealed());
        assert_eq!(sb_sealed.read_vec(0, 16).unwrap(), b"sealed-payload!!");
        assert_eq!(
            sb_sealed.write_at(0, b"nope").unwrap_err(),
            crate::SharedBufferError::WriteSealed
        );

        // 5c. Linux `O_RDONLY` reopened `/proc/self/fd/N` memfd attenuates to READ-only.
        {
            let mut rec = crate::ProcProcessRecord::minimal(
                pid.get(),
                0,
                String::from("client"),
                String::from("/bin/client"),
            );
            rec.fds = snapshot_process_fds(&shared.descriptors_handle.lock());
            container.proc_registry().register_process(rec);
        }
        let proc_fd_path = alloc::format!("/proc/self/fd/{mfd_rw}\0");
        write_mem(name_addr, proc_fd_path.as_bytes());
        let mfd_ro = dispatch_sys(
            &mut process,
            &mut platform,
            &mut thread,
            SYS_OPENAT,
            [AT_FDCWD, name_addr, O_RDONLY | O_CLOEXEC, 0, 0, 0],
        );
        assert!((mfd_ro as i64) >= 0);
        build_sendmsg(b"attach-ro", &[mfd_ro as i32]);
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_SENDMSG,
                [sock_fd, msghdr_addr, 0, 0, 0, 0],
            ),
            9
        );
        let msg = poll_ready(server.recv_message(64))
            .expect("recv ro")
            .expect("msg");
        assert_eq!(&msg.bytes[..], b"attach-ro");
        let crate::IpcAttachment::SharedBuffer(sb_ro) = &msg.attachments[0] else {
            panic!("expected SharedBuffer attachment");
        };
        assert_eq!(sb_ro.rights(), crate::SharedBufferRights::READ);
        assert!(!sb_ro.is_write_sealed());
        assert_eq!(sb_ro.read_vec(0, 16).unwrap(), b"frame-from-wasm!");
        assert_eq!(
            sb_ro.write_at(0, b"nope").unwrap_err(),
            crate::SharedBufferError::PermissionDenied {
                required: crate::SharedBufferRights::WRITE,
            }
        );

        // 5d. Non-memfd fd (pipe) is rejected atomically with EOPNOTSUPP and no bytes leaked.
        let pipe_fds_addr = scratch + 0x500;
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_PIPE2,
                [pipe_fds_addr, O_CLOEXEC, 0, 0, 0, 0],
            ),
            0
        );
        let pipe_raw = read_mem(pipe_fds_addr, 8);
        let pipe_rfd = i32::from_le_bytes(pipe_raw[0..4].try_into().unwrap());
        let pipe_wfd = i32::from_le_bytes(pipe_raw[4..8].try_into().unwrap());
        build_sendmsg(b"must-not-arrive", &[pipe_rfd]);
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_SENDMSG,
                [sock_fd, msghdr_addr, 0, 0, 0, 0],
            ),
            neg(95), // EOPNOTSUPP
        );
        assert!(!server.readiness().readable);
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_CLOSE,
                [pipe_rfd as u64, 0, 0, 0, 0, 0],
            ),
            0
        );
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_CLOSE,
                [pipe_wfd as u64, 0, 0, 0, 0, 0],
            ),
            0
        );

        // Helper for Linux `recvmsg` reading bytes + `SCM_RIGHTS` fds + `msg_flags`.
        let recv_with_cmsg = |proc: &mut Process<
            LinuxResources<crate::test_support::TestNetworkService, crate::NoVsock>,
        >,
                              plat: &mut LinuxThreadPlatform<
            NativeTestCpu,
            crate::test_support::TestNetworkService,
            crate::test_support::UnsupportedStorage,
            crate::NoVsock,
            NativeSpace<DummyTables>,
        >,
                              thr: &mut DummyThread,
                              flags: u64|
         -> (Vec<u8>, Vec<i32>, u32) {
            let mut iov = [0u8; 16];
            iov[0..8].copy_from_slice(&data_addr.to_le_bytes());
            iov[8..16].copy_from_slice(&64u64.to_le_bytes());
            write_mem(iov_addr, &iov);
            write_mem(cmsg_addr, &[0u8; 64]);

            let mut hdr = [0u8; 56];
            hdr[16..24].copy_from_slice(&iov_addr.to_le_bytes());
            hdr[24..32].copy_from_slice(&1u64.to_le_bytes());
            hdr[32..40].copy_from_slice(&cmsg_addr.to_le_bytes());
            hdr[40..48].copy_from_slice(&64u64.to_le_bytes());
            write_mem(msghdr_addr, &hdr);

            let n = dispatch_sys(
                proc,
                plat,
                thr,
                SYS_RECVMSG,
                [sock_fd, msghdr_addr, flags, 0, 0, 0],
            );
            assert!((n as i64) >= 0, "recvmsg failed: {}", n as i64);
            let out_hdr = read_mem(msghdr_addr, 56);
            let controllen = u64::from_le_bytes(out_hdr[40..48].try_into().unwrap()) as usize;
            let msg_flags = u32::from_le_bytes(out_hdr[48..52].try_into().unwrap());
            let mut fds = Vec::new();
            if controllen >= 16 {
                let cmsg = read_mem(cmsg_addr, controllen);
                let cmsg_len = u64::from_le_bytes(cmsg[0..8].try_into().unwrap()) as usize;
                let level = i32::from_le_bytes(cmsg[8..12].try_into().unwrap());
                let kind = i32::from_le_bytes(cmsg[12..16].try_into().unwrap());
                assert_eq!(level, SOL_SOCKET as i32);
                assert_eq!(kind, SCM_RIGHTS);
                for &chunk in cmsg[16..cmsg_len].as_chunks::<4>().0 {
                    fds.push(i32::from_le_bytes(chunk));
                }
            }
            (read_mem(data_addr, n as usize), fds, msg_flags)
        };

        // 6a. Wasm attenuated READ-only SharedBuffer (e.g. XKB keymap) -> Linux
        //     `recvmsg(MSG_CMSG_CLOEXEC)` delivers sealed read-only memfd.
        let keymap = crate::SharedBuffer::new(PhysFrame::SIZE as u64).unwrap();
        keymap.write_at(0, b"xkb_keymap { ... }").unwrap();
        let keymap_ro = keymap.attenuate(crate::SharedBufferRights::READ);
        poll_ready(server.send_message(
            b"keymap",
            alloc::vec![crate::IpcAttachment::SharedBuffer(keymap_ro)],
        ))
        .expect("Wasm send keymap");

        let (bytes, fds, msg_flags) =
            recv_with_cmsg(&mut process, &mut platform, &mut thread, MSG_CMSG_CLOEXEC);
        assert_eq!(bytes, b"keymap");
        assert_eq!(msg_flags & MSG_CTRUNC, 0);
        assert_eq!(fds.len(), 1);
        let km_fd = fds[0] as u64;

        // FD_CLOEXEC honored via MSG_CMSG_CLOEXEC.
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_FCNTL,
                [km_fd, F_GETFD, 0, 0, 0, 0],
            ),
            FD_CLOEXEC
        );
        // Seals enforce immutability on the Linux side.
        let seals = dispatch_sys(
            &mut process,
            &mut platform,
            &mut thread,
            SYS_FCNTL,
            [km_fd, F_GET_SEALS, 0, 0, 0, 0],
        ) as u32;
        let expected_ro_seals =
            F_SEAL_WRITE | F_SEAL_FUTURE_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
        assert_eq!(seals & expected_ro_seals, expected_ro_seals);

        // Content readable via pread64; write() refused with EBADF;
        // mmap(PROT_READ|PROT_WRITE, MAP_SHARED) refused with EACCES;
        // mmap(PROT_READ, MAP_SHARED) succeeds and sees exact bytes.
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_PREAD64,
                [km_fd, io_buf, 18, 0, 0, 0],
            ),
            18
        );
        assert_eq!(read_mem(io_buf, 18), b"xkb_keymap { ... }");
        write_mem(io_buf, b"hack");
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_WRITE,
                [km_fd, io_buf, 4, 0, 0, 0],
            ),
            neg(9), // EBADF
        );
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_MMAP,
                [
                    0,
                    PhysFrame::SIZE as u64,
                    PROT_READ | PROT_WRITE,
                    MAP_SHARED,
                    km_fd,
                    0
                ],
            ),
            neg(13), // EACCES
        );
        let mapped_ro = dispatch_sys(
            &mut process,
            &mut platform,
            &mut thread,
            SYS_MMAP,
            [0, PhysFrame::SIZE as u64, PROT_READ, MAP_SHARED, km_fd, 0],
        );
        assert!(
            (mapped_ro as i64) > 0,
            "RO mmap failed: {}",
            mapped_ro as i64
        );
        let mut mapped_bytes = [0u8; 18];
        poll_ready(shared.linux_memory(None).read(mapped_ro, &mut mapped_bytes))
            .expect("demand-fault RO memfd mapping");
        assert_eq!(&mapped_bytes, b"xkb_keymap { ... }");

        // 6b. Wasm writable SharedBuffer -> Linux `recvmsg(0)` without CLOEXEC,
        //     and Linux write reflects immediately in Wasm `read_vec`.
        let rw_buf = crate::SharedBuffer::new(PhysFrame::SIZE as u64).unwrap();
        rw_buf.write_at(0, b"from-server").unwrap();
        poll_ready(server.send_message(
            b"rw-buf",
            alloc::vec![crate::IpcAttachment::SharedBuffer(rw_buf.clone())],
        ))
        .expect("Wasm send rw_buf");
        let (bytes, fds, msg_flags) = recv_with_cmsg(&mut process, &mut platform, &mut thread, 0);
        assert_eq!(bytes, b"rw-buf");
        assert_eq!(msg_flags & MSG_CTRUNC, 0);
        assert_eq!(fds.len(), 1);
        let rw_fd = fds[0] as u64;
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_FCNTL,
                [rw_fd, F_GETFD, 0, 0, 0, 0],
            ),
            0
        );
        write_mem(io_buf, b"linux-wrote");
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_WRITE,
                [rw_fd, io_buf, 11, 0, 0, 0],
            ),
            11
        );
        assert_eq!(rw_buf.read_vec(0, 11).unwrap(), b"linux-wrote");

        // 6c. RLIMIT_NOFILE exhaustion yields MSG_CTRUNC and leaks zero fds.
        let open_count = process
            .descriptors_handle()
            .lock()
            .entries
            .iter()
            .filter(|e| e.is_some())
            .count() as u64;
        let rlim_addr = scratch + 0x600;
        let mut rlim = [0u8; 16];
        rlim[0..8].copy_from_slice(&open_count.to_le_bytes());
        rlim[8..16].copy_from_slice(&1024u64.to_le_bytes());
        write_mem(rlim_addr, &rlim);
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_PRLIMIT64,
                [0, RLIMIT_NOFILE, rlim_addr, 0, 0, 0],
            ),
            0
        );
        poll_ready(server.send_message(
            b"trunc!",
            alloc::vec![crate::IpcAttachment::SharedBuffer(
                keymap.attenuate(crate::SharedBufferRights::READ)
            )],
        ))
        .expect("Wasm send under RLIMIT_NOFILE");
        let (bytes, fds, msg_flags) =
            recv_with_cmsg(&mut process, &mut platform, &mut thread, MSG_CMSG_CLOEXEC);
        assert_eq!(bytes, b"trunc!");
        assert!(fds.is_empty());
        assert_ne!(msg_flags & MSG_CTRUNC, 0);
        assert_eq!(
            process
                .descriptors_handle()
                .lock()
                .entries
                .iter()
                .filter(|e| e.is_some())
                .count() as u64,
            open_count
        );

        // Restore RLIMIT_NOFILE so we can open a second socket for teardown tests.
        let mut big_rlim = [0u8; 16];
        big_rlim[0..8].copy_from_slice(&1024u64.to_le_bytes());
        big_rlim[8..16].copy_from_slice(&1024u64.to_le_bytes());
        write_mem(rlim_addr, &big_rlim);
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_PRLIMIT64,
                [0, RLIMIT_NOFILE, rlim_addr, 0, 0, 0],
            ),
            0
        );

        // 7a. Dropping Wasm server delivers clean EOF, POLLHUP|POLLRDHUP, and EPIPE.
        drop(server);
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_READ,
                [sock_fd, io_buf, 16, 0, 0, 0],
            ),
            0
        );
        write_pollfd(sock_fd as i32, POLLIN | POLLRDHUP);
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_POLL,
                [pollfd_addr, 1, 0, 0, 0, 0],
            ),
            1
        );
        let revents = i16::from_le_bytes(read_mem(pollfd_addr + 6, 2).try_into().unwrap());
        assert_ne!(revents & POLLHUP, 0);
        assert_ne!(revents & POLLRDHUP, 0);
        write_mem(io_buf, b"after-eof");
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_WRITE,
                [sock_fd, io_buf, 9, 0, 0, 0],
            ),
            neg(32), // EPIPE
        );

        // 7b. Closing the Linux socket delivers clean EOF to Wasm and removes
        //     the entry from the container's UnixBridgeTable.
        let sock2 = dispatch_sys(
            &mut process,
            &mut platform,
            &mut thread,
            SYS_SOCKET,
            [AF_UNIX, SOCK_STREAM, 0, 0, 0, 0],
        );
        let ok_len = write_sockaddr_un(sa_addr, b"/run/wayland-0");
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_CONNECT,
                [sock2, sa_addr, ok_len, 0, 0, 0],
            ),
            0
        );
        let server2 = poll_ready(listener.accept())
            .expect("second accept")
            .expect("listener stays open");
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_CLOSE,
                [sock2, 0, 0, 0, 0, 0],
            ),
            0
        );
        assert!(poll_ready(server2.recv_message(64)).unwrap().is_none());
        assert_eq!(
            poll_ready(server2.send_message(b"gone", Vec::new())),
            Err(crate::IpcError::Closed)
        );
        assert_eq!(
            dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_CLOSE,
                [sock_fd, 0, 0, 0, 0, 0],
            ),
            0
        );
        assert!(container.unix_bridges().is_empty());
        drop(executor);
    }

    #[test]
    fn named_unix_sockets_container_vfs_isolation_permissions_and_bridge_precedence() {
        use crate::test_support::UnsupportedStorage;
        use crate::vfs::{MountGrant, MountSharing, MountedFs};
        use crate::{
            BOOT_DEVICE, BootFs, ContainerConfig, ContainerId, ContainerMountSharing,
            ContainerMountSpec, EmbeddedBootFs, GuestIsa, LinuxContainer, MemoryFs, MountTable,
            Namespace, SharedOwner,
        };
        use helios_hal::cpu::ProcessorId;
        use helios_hal::fs::{FileSystem, FileSystemRights, FsPath, NodeKind};
        use helios_hal::watchdog::ProgressCounter;
        use helios_linux::syscall::{Credentials, Start, UtsField};

        let _pool_turn = crate::memory::test_pool::serialise();

        // Host namespace with isolated writable MemoryFs roots for Container A and Container B,
        // plus a read-only MemoryFs mounted at `/ro`.
        let boot_fs = BootFs::new(EmbeddedBootFs::new(&[], &[]), BOOT_DEVICE);
        let host_ns = Namespace::<UnsupportedStorage>::new(MountTable::new(boot_fs, 8));
        let root_auth = ProcessAuthority::root();
        let rw = FileSystemRights::READ | FileSystemRights::WRITE;

        let mount_mem =
            |point: &str, rights: FileSystemRights, sharing: MountSharing| -> MemoryFs {
                let fs = MemoryFs::new(host_ns.table().allocate_device());
                let cap = root_auth.derive_mount_cap(point).unwrap();
                poll_ready(host_ns.mount(
                    &cap,
                    MountedFs::Memory(fs.clone()),
                    MountGrant { rights, sharing },
                ))
                .expect("mount memory fs");
                fs
            };

        let fs_a = mount_mem("/root_a", rw, MountSharing::Private);
        let fs_b = mount_mem("/root_b", rw, MountSharing::Private);
        let _fs_ro = mount_mem("/ro_src", FileSystemRights::READ, MountSharing::Shared);

        let payer = crate::StoragePayer::for_test();
        poll_ready(fs_a.create_directory(FsPath::new("tmp").unwrap(), 0, &payer)).unwrap();
        poll_ready(fs_a.create_directory(FsPath::new("run").unwrap(), 0, &payer)).unwrap();
        poll_ready(fs_a.create_directory(FsPath::new("ro").unwrap(), 0, &payer)).unwrap();
        poll_ready(fs_a.open(
            FsPath::new("tmp/regular").unwrap(),
            helios_hal::fs::OpenFlags::CREATE,
            0,
            &payer,
        ))
        .unwrap();
        poll_ready(fs_a.symlink(
            "/tmp/SingletonSocket",
            FsPath::new("tmp/link.sock").unwrap(),
            0,
            &payer,
        ))
        .unwrap();
        poll_ready(fs_b.create_directory(FsPath::new("tmp").unwrap(), 0, &payer)).unwrap();

        let (_bridge_listener, bridge_connector) = crate::ipc_listener(4);
        let rwx = DirectoryAuthorityRights::all();
        let container_a = Arc::new(
            poll_ready(LinuxContainer::create(
                ContainerId::new(core::num::NonZeroU64::new(101).unwrap()),
                &root_auth,
                &host_ns,
                ProcessAuthority::root(),
                ContainerConfig {
                    root: ContainerMountSpec {
                        source_path: String::from("/root_a"),
                        target_path: String::from("/"),
                        rights: rwx,
                        sharing: ContainerMountSharing::Private,
                    },
                    mounts: alloc::vec![ContainerMountSpec {
                        source_path: String::from("/ro_src"),
                        target_path: String::from("/ro"),
                        rights: DirectoryAuthorityRights::READ | DirectoryAuthorityRights::EXECUTE,
                        sharing: ContainerMountSharing::Shared,
                    }],
                    shared_owner: SharedOwner { uid: 0, gid: 0 },
                    credentials: Credentials::root(),
                    hostname: UtsField::from_bytes(b"box-a").unwrap(),
                    domainname: UtsField::from_bytes(b"").unwrap(),
                    socket_bridges: alloc::vec![crate::ContainerSocketBridge {
                        path: String::from("/run/wayland-0"),
                        connector: bridge_connector,
                    }],
                },
            ))
            .expect("create container A"),
        );
        let container_b = Arc::new(
            poll_ready(LinuxContainer::create(
                ContainerId::new(core::num::NonZeroU64::new(102).unwrap()),
                &root_auth,
                &host_ns,
                ProcessAuthority::root(),
                ContainerConfig {
                    root: ContainerMountSpec {
                        source_path: String::from("/root_b"),
                        target_path: String::from("/"),
                        rights: rwx,
                        sharing: ContainerMountSharing::Private,
                    },
                    mounts: Vec::new(),
                    shared_owner: SharedOwner { uid: 0, gid: 0 },
                    credentials: Credentials::root(),
                    hostname: UtsField::from_bytes(b"box-b").unwrap(),
                    domainname: UtsField::from_bytes(b"").unwrap(),
                    socket_bridges: Vec::new(),
                },
            ))
            .expect("create container B"),
        );

        let cpu = NativeTestCpu {
            isa: helios_hal::native::InstructionSet::X86_64,
            user_end: 1usize << 32,
        };
        let executor = crate::Executor::new(
            crate::ExecutorGroup::new(crate::test_support::single_node_pool(1)),
            ProgressCounter::new(),
            ProcessorId::new(0),
        );
        let spawner = executor.spawner(cpu.clone());
        let timer = executor.timer(cpu.clone());
        let runtime_state: HostRuntimeState<
            NativeTestCpu,
            crate::test_support::TestNetworkService,
            UnsupportedStorage,
            crate::NoVsock,
        > = crate::RuntimeState::new(
            cpu.timebase(),
            1,
            0,
            crate::BootPayload::for_tests(),
            GuestIsa::for_build_target(
                crate::test_support::TestCpu::with_entropy(0).native_feature_probe(),
            ),
        );
        runtime_state.install_root_entropy(triomphe::Arc::new(
            crate::RootEntropy::from_platform(
                &cpu,
                None,
                None,
                crate::MachineGeneration::new(None),
            )
            .expect("test CPU has entropy"),
        ));
        let instance_registry = crate::InstanceRegistry::new();

        let make_proc_env = |name: &str,
                             pid_num: u32,
                             container: Arc<LinuxContainer<UnsupportedStorage>>,
                             unix_sockets: LinuxUnixSocketRegistry<
            crate::test_support::TestNetworkService,
            crate::NoVsock,
        >,
                             creds: Credentials,
                             cwd: Option<&str>| {
            let launched = instance_registry.register(name, 1);
            let iid = launched.id();
            let inst_spawner = spawner.instance_spawner(crate::TaskFunding::Instance, &launched);
            let space = Arc::new(cpu.create_space().expect("create space"));
            let scratch = 0x20_0000u64;
            space
                .map(
                    VirtRange::new(VirtAddr::new(scratch as usize), 4 * PhysFrame::SIZE),
                    &[],
                    PageFlags::READ | PageFlags::WRITE,
                )
                .expect("map scratch");
            let native_spaces = crate::NativeSpaceRegistry::new();
            let swap_registration = Arc::new(native_spaces.register(
                Arc::clone(&space),
                crate::MemoryOwner::new(iid.raw()),
                0,
            ));
            let pid = NonZeroU32::new(pid_num).unwrap();
            let proc = Process::<
                LinuxResources<crate::test_support::TestNetworkService, crate::NoVsock>,
            >::with_descriptors(
                Abi::X86_64,
                pid,
                0x10_0000,
                syscall::standard_streams::<
                    LinuxResources<crate::test_support::TestNetworkService, crate::NoVsock>,
                >(),
                Start {
                    credentials: creds,
                    cwd: cwd.map(String::from),
                    ..Start::default()
                },
            );
            let exec_context = ProgramExecContext {
                cpu: cpu.clone(),
                timer: timer.clone(),
                spawner: spawner.clone(),
                runtime_state: runtime_state.clone(),
                instance_registry: instance_registry.clone(),
                parent_instance_id: None,
                read_serial: |_, _| {},
                write_serial: crate::DebugSerialWriter::of::<super::test_store::DiscardPort>(),
            };
            let output_mode = OutputMode::Serial;
            let tty = LinuxTtyState::new(&root_auth, &output_mode, iid);
            let shared = Arc::new(LinuxShared {
                cpu: cpu.clone(),
                timer: timer.clone(),
                spawner: inst_spawner,
                runtime_state: runtime_state.clone(),
                exec_runtime: LinuxExecRuntime {
                    exec_context,
                    native_spaces,
                    wasm: None,
                },
                read_serial: |_, _| {},
                write_serial: crate::DebugSerialWriter::of::<super::test_store::DiscardPort>(),
                output_mode,
                launched_instance: launched,
                signal_state: WasixSignalState::new(),
                namespaces: container.namespaces_root().root_set(),
                user_ns_handle: proc.user_ns_handle(),
                pid_chain: proc.pid_chain().to_vec(),
                proc_entries: alloc::vec![(container.proc_registry().clone(), pid.get(), 0)],
                container,
                unix_sockets,
                grants: LinuxGrants::derive(&root_auth),
                pid,
                ppid: 0,
                exe_path: String::from("/bin/test"),
                argv: alloc::vec![String::from("/bin/test")],
                env: Vec::new(),
                auxv: Vec::new(),
                cwd_handle: proc.cwd_handle(),
                descriptors_handle: proc.descriptors_handle(),
                credentials_handle: proc.credentials_handle(),
                maps_source: proc.maps_source(),
                proc_signals: proc.process_signals(),
                tty: spin::Mutex::new(tty),
                serial_peek: spin::Mutex::new(Vec::new()),
                clock: spin::Mutex::new(crate::KernelClock::new(
                    cpu.clone(),
                    runtime_state.clone(),
                )),
                abi: Abi::X86_64,
                registers: Abi::X86_64.system_call_registers(),
                user: cpu.user_range(),
                stack_top: 0x80_0000,
                stack_base: 0x70_0000,
                image_end: 0x10_0000,
                sigreturn_trampoline: 0,
                maps: spin::Mutex::new(Vec::new()),
                space: Arc::clone(&space),
                swap_registration,
                shared_mem: Arc::new(spin::Mutex::new(SharedMemoryTable::new())),
                process_cpu_ticks: AtomicU64::new(0),
                process_sys_ticks: AtomicU64::new(0),
                peak_rss_kib: AtomicU64::new(0),
                syslog_cursor: spin::Mutex::new(0),
                syslog_clear_after: AtomicU64::new(0),
                fatal_error: spin::Mutex::new(None),
                exec_handoff: spin::Mutex::new(None),
                running_tasks: AtomicUsize::new(0),
                tasks_drained: helios_sync::Notify::new(),
            });
            let platform = LinuxThreadPlatform::new(Arc::clone(&shared), pid);
            (proc, shared, platform, space, scratch)
        };

        let reg_a = LinuxUnixSocketRegistry::new();
        let reg_b = LinuxUnixSocketRegistry::new();

        let (mut proc_a, shared_a, mut plat_a, space_a, scratch_a) = make_proc_env(
            "srv-a",
            1,
            Arc::clone(&container_a),
            reg_a.clone(),
            Credentials::root(),
            Some("/tmp"),
        );
        let unpriv = Credentials::for_ids(1000, 1000, Vec::new());
        let (mut proc_a_unpriv, shared_a_u, mut plat_a_u, space_a_u, scratch_a_u) = make_proc_env(
            "cli-a-unpriv",
            2,
            Arc::clone(&container_a),
            reg_a.clone(),
            unpriv,
            Some("/tmp"),
        );
        let (mut proc_b, shared_b, mut plat_b, space_b, scratch_b) = make_proc_env(
            "cli-b",
            1,
            Arc::clone(&container_b),
            reg_b,
            Credentials::root(),
            Some("/tmp"),
        );
        let mut thread = DummyThread;

        const SYS_CLOSE: u64 = 3;
        const SYS_SOCKET: u64 = 41;
        const SYS_CONNECT: u64 = 42;
        const SYS_ACCEPT4: u64 = 288;
        const SYS_BIND: u64 = 49;
        const SYS_LISTEN: u64 = 50;
        const SYS_GETPEERNAME: u64 = 52;
        const SYS_UMASK: u64 = 95;
        const SYS_UNLINKAT: u64 = 263;
        const SYS_FCHMODAT: u64 = 268;
        const AT_FDCWD: u64 = (-100i64) as u64;
        const AF_UNIX: u64 = 1;
        const SOCK_STREAM: u64 = 1;
        const SOCK_NONBLOCK: u64 = 0o4000;

        let neg = |e: u64| e.wrapping_neg();
        let run_sys = |proc: &mut Process<
            LinuxResources<crate::test_support::TestNetworkService, crate::NoVsock>,
        >,
                       shared: &Arc<
            LinuxShared<
                NativeTestCpu,
                crate::test_support::TestNetworkService,
                UnsupportedStorage,
                crate::NoVsock,
                NativeSpace<DummyTables>,
            >,
        >,
                       plat: &mut LinuxThreadPlatform<
            NativeTestCpu,
            crate::test_support::TestNetworkService,
            UnsupportedStorage,
            crate::NoVsock,
            NativeSpace<DummyTables>,
        >,
                       thr: &mut DummyThread,
                       number: u64,
                       arguments: [u64; 6]|
         -> u64 {
            let mut memory = shared.linux_memory(None);
            match poll_ready(syscall::dispatch(
                proc,
                Call { number, arguments },
                &mut memory,
                thr,
                plat,
            )) {
                ControlFlow::Continue(SyscallOutcome::Return(v)) => v,
                other => panic!("unexpected outcome for #{number}: {other:?}"),
            }
        };
        let write_sa_path =
            |space: &Arc<NativeSpace<DummyTables>>, addr: u64, path: &[u8]| -> u64 {
                let mut raw = alloc::vec![0u8; 2 + path.len() + 1];
                raw[0..2].copy_from_slice(&(AF_UNIX as u16).to_le_bytes());
                raw[2..2 + path.len()].copy_from_slice(path);
                space.write(VirtAddr::new(addr as usize), &raw).unwrap();
                raw.len() as u64
            };
        let write_sa_abs = |space: &Arc<NativeSpace<DummyTables>>, addr: u64, name: &[u8]| -> u64 {
            let mut raw = alloc::vec![0u8; 3 + name.len()];
            raw[0..2].copy_from_slice(&(AF_UNIX as u16).to_le_bytes());
            raw[2] = 0;
            raw[3..3 + name.len()].copy_from_slice(name);
            space.write(VirtAddr::new(addr as usize), &raw).unwrap();
            raw.len() as u64
        };

        // 1. umask(0o077) -> bind("/tmp/SingletonSocket") creates S_IFSOCK with mode 0o700.
        assert_eq!(
            run_sys(
                &mut proc_a,
                &shared_a,
                &mut plat_a,
                &mut thread,
                SYS_UMASK,
                [0o077, 0, 0, 0, 0, 0],
            ),
            0o022
        );
        let srv_fd = run_sys(
            &mut proc_a,
            &shared_a,
            &mut plat_a,
            &mut thread,
            SYS_SOCKET,
            [AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, 0, 0, 0],
        );
        let sock_path_len = write_sa_path(&space_a, scratch_a, b"/tmp/SingletonSocket");
        assert_eq!(
            run_sys(
                &mut proc_a,
                &shared_a,
                &mut plat_a,
                &mut thread,
                SYS_BIND,
                [srv_fd, scratch_a, sock_path_len, 0, 0, 0],
            ),
            0
        );
        let meta = poll_ready(fs_a.stat(FsPath::new("tmp/SingletonSocket").unwrap())).unwrap();
        assert_eq!(meta.kind, NodeKind::Socket);
        let posix = fs_a
            .unix_metadata(FsPath::new("tmp/SingletonSocket").unwrap())
            .unwrap();
        assert_eq!(posix.attributes.permissions & 0o7777, 0o700);
        assert_eq!(
            run_sys(
                &mut proc_a,
                &shared_a,
                &mut plat_a,
                &mut thread,
                SYS_LISTEN,
                [srv_fd, 4, 0, 0, 0, 0],
            ),
            0
        );

        // 2. Read-only mount refuses bind with EROFS; cross-ABI bridge path refuses bind with EADDRINUSE.
        let tmp_sock = run_sys(
            &mut proc_a,
            &shared_a,
            &mut plat_a,
            &mut thread,
            SYS_SOCKET,
            [AF_UNIX, SOCK_STREAM, 0, 0, 0, 0],
        );
        let ro_len = write_sa_path(&space_a, scratch_a + 0x100, b"/ro/denied.sock");
        assert_eq!(
            run_sys(
                &mut proc_a,
                &shared_a,
                &mut plat_a,
                &mut thread,
                SYS_BIND,
                [tmp_sock, scratch_a + 0x100, ro_len, 0, 0, 0],
            ),
            neg(30), // EROFS
        );
        let bridge_len = write_sa_path(&space_a, scratch_a + 0x100, b"/run/wayland-0");
        assert_eq!(
            run_sys(
                &mut proc_a,
                &shared_a,
                &mut plat_a,
                &mut thread,
                SYS_BIND,
                [tmp_sock, scratch_a + 0x100, bridge_len, 0, 0, 0],
            ),
            neg(98), // EADDRINUSE (cannot spoof configured cross-ABI bridge)
        );
        // Connecting to a regular file returns ECONNREFUSED.
        let reg_len = write_sa_path(&space_a, scratch_a + 0x100, b"/tmp/regular");
        assert_eq!(
            run_sys(
                &mut proc_a,
                &shared_a,
                &mut plat_a,
                &mut thread,
                SYS_CONNECT,
                [tmp_sock, scratch_a + 0x100, reg_len, 0, 0, 0],
            ),
            neg(111), // ECONNREFUSED
        );

        // 3. Unprivileged client in Container A gets EACCES on 0o700 socket; chmod 0o777 allows connect
        //    via relative path AND via symlink, and getpeername returns listener's bound `/tmp/SingletonSocket`.
        let u_cli = run_sys(
            &mut proc_a_unpriv,
            &shared_a_u,
            &mut plat_a_u,
            &mut thread,
            SYS_SOCKET,
            [AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, 0, 0, 0],
        );
        let rel_len = write_sa_path(&space_a_u, scratch_a_u, b"SingletonSocket");
        assert_eq!(
            run_sys(
                &mut proc_a_unpriv,
                &shared_a_u,
                &mut plat_a_u,
                &mut thread,
                SYS_CONNECT,
                [u_cli, scratch_a_u, rel_len, 0, 0, 0],
            ),
            neg(13), // EACCES
        );
        space_a
            .write(
                VirtAddr::new((scratch_a + 0x200) as usize),
                b"/tmp/SingletonSocket\0",
            )
            .unwrap();
        assert_eq!(
            run_sys(
                &mut proc_a,
                &shared_a,
                &mut plat_a,
                &mut thread,
                SYS_FCHMODAT,
                [AT_FDCWD, scratch_a + 0x200, 0o777, 0, 0, 0],
            ),
            0
        );
        let link_len = write_sa_path(&space_a_u, scratch_a_u + 0x100, b"/tmp/link.sock");
        assert_eq!(
            run_sys(
                &mut proc_a_unpriv,
                &shared_a_u,
                &mut plat_a_u,
                &mut thread,
                SYS_CONNECT,
                [u_cli, scratch_a_u + 0x100, link_len, 0, 0, 0],
            ),
            0
        );
        // getpeername returns `/tmp/SingletonSocket` (server's bound address, not symlink path).
        space_a_u
            .write(
                VirtAddr::new((scratch_a_u + 0x200) as usize),
                &110u32.to_le_bytes(),
            )
            .unwrap();
        assert_eq!(
            run_sys(
                &mut proc_a_unpriv,
                &shared_a_u,
                &mut plat_a_u,
                &mut thread,
                SYS_GETPEERNAME,
                [u_cli, scratch_a_u + 0x204, scratch_a_u + 0x200, 0, 0, 0],
            ),
            0
        );
        let mut peer_len_b = [0u8; 4];
        space_a_u
            .read(
                VirtAddr::new((scratch_a_u + 0x200) as usize),
                &mut peer_len_b,
            )
            .unwrap();
        let peer_len = u32::from_le_bytes(peer_len_b) as usize;
        let mut peer_raw = alloc::vec![0u8; peer_len];
        space_a_u
            .read(VirtAddr::new((scratch_a_u + 0x204) as usize), &mut peer_raw)
            .unwrap();
        assert_eq!(&peer_raw[2..], b"/tmp/SingletonSocket\0");

        let acc_fd = run_sys(
            &mut proc_a,
            &shared_a,
            &mut plat_a,
            &mut thread,
            SYS_ACCEPT4,
            [srv_fd, 0, 0, SOCK_NONBLOCK, 0, 0],
        );
        assert!((acc_fd as i64) >= 0);

        // 4. Container isolation: Container A binds abstract `\0shared-svc`, Container B cannot
        //    connect to Container A's abstract socket OR pathname socket, and can bind `\0shared-svc` itself.
        let abs_srv_a = run_sys(
            &mut proc_a,
            &shared_a,
            &mut plat_a,
            &mut thread,
            SYS_SOCKET,
            [AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, 0, 0, 0],
        );
        let abs_len_a = write_sa_abs(&space_a, scratch_a + 0x300, b"shared-svc");
        assert_eq!(
            run_sys(
                &mut proc_a,
                &shared_a,
                &mut plat_a,
                &mut thread,
                SYS_BIND,
                [abs_srv_a, scratch_a + 0x300, abs_len_a, 0, 0, 0],
            ),
            0
        );
        assert_eq!(
            run_sys(
                &mut proc_a,
                &shared_a,
                &mut plat_a,
                &mut thread,
                SYS_LISTEN,
                [abs_srv_a, 4, 0, 0, 0, 0],
            ),
            0
        );

        let cli_b = run_sys(
            &mut proc_b,
            &shared_b,
            &mut plat_b,
            &mut thread,
            SYS_SOCKET,
            [AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, 0, 0, 0],
        );
        let abs_len_b = write_sa_abs(&space_b, scratch_b, b"shared-svc");
        assert_eq!(
            run_sys(
                &mut proc_b,
                &shared_b,
                &mut plat_b,
                &mut thread,
                SYS_CONNECT,
                [cli_b, scratch_b, abs_len_b, 0, 0, 0],
            ),
            neg(111), // ECONNREFUSED: isolated from Container A's abstract namespace
        );
        let path_len_b = write_sa_path(&space_b, scratch_b + 0x100, b"/tmp/SingletonSocket");
        assert_eq!(
            run_sys(
                &mut proc_b,
                &shared_b,
                &mut plat_b,
                &mut thread,
                SYS_CONNECT,
                [cli_b, scratch_b + 0x100, path_len_b, 0, 0, 0],
            ),
            neg(2), // ENOENT: isolated from Container A's VFS
        );
        // Container B can bind the same abstract name in its own isolated namespace.
        assert_eq!(
            run_sys(
                &mut proc_b,
                &shared_b,
                &mut plat_b,
                &mut thread,
                SYS_BIND,
                [cli_b, scratch_b, abs_len_b, 0, 0, 0],
            ),
            0
        );

        // 5. Closing listener leaves pathname node on disk (stale -> ECONNREFUSED) until unlink().
        assert_eq!(
            run_sys(
                &mut proc_a,
                &shared_a,
                &mut plat_a,
                &mut thread,
                SYS_CLOSE,
                [srv_fd, 0, 0, 0, 0, 0],
            ),
            0
        );
        assert_eq!(
            run_sys(
                &mut proc_a,
                &shared_a,
                &mut plat_a,
                &mut thread,
                SYS_CONNECT,
                [tmp_sock, scratch_a, sock_path_len, 0, 0, 0],
            ),
            neg(111), // ECONNREFUSED on stale socket file
        );
        assert_eq!(
            run_sys(
                &mut proc_a,
                &shared_a,
                &mut plat_a,
                &mut thread,
                SYS_UNLINKAT,
                [AT_FDCWD, scratch_a + 0x200, 0, 0, 0, 0],
            ),
            0
        );
        assert_eq!(
            run_sys(
                &mut proc_a,
                &shared_a,
                &mut plat_a,
                &mut thread,
                SYS_BIND,
                [tmp_sock, scratch_a, sock_path_len, 0, 0, 0],
            ),
            0
        );

        drop(executor);
    }

    #[test]
    fn linux_unix_bridge_transfers_dmabuf_sync_file_and_syncobj_end_to_end() {
        use core::pin::pin;
        use futures::channel::oneshot;
        use helios_hal::cpu::ProcessorId;
        use helios_hal::device::{DeviceRegion, DeviceRegionAttributes};
        use helios_hal::display::{
            BlobId, BlobRequest, CapsetId, CapsetInfo, CapsetList, CommandStream, ContextId,
            ContextName, DisplayMode, FenceId, Gpu3d, Gpu3dCapabilities, Gpu3dResult, PixelFormat,
            RingCount, RingIndex, Submission,
        };
        use helios_hal::iommu::PhysicalRange;
        use helios_hal::watchdog::ProgressCounter;
        use helios_linux::syscall::{
            Credentials, DMA_BUF_IOCTL_IMPORT_SYNC_FILE, DMA_BUF_SYNC_RW, DRM_CLOEXEC,
            DRM_IOCTL_PRIME_HANDLE_TO_FD, DRM_IOCTL_SYNCOBJ_CREATE, DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD,
            DRM_IOCTL_SYNCOBJ_QUERY, DRM_IOCTL_VIRTGPU_CONTEXT_INIT, DRM_IOCTL_VIRTGPU_EXECBUFFER,
            DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB, DRM_RDWR, SYNC_IOC_FILE_INFO, UtsField,
            VIRTGPU_BLOB_FLAG_USE_SHAREABLE, VIRTGPU_BLOB_MEM_HOST3D,
            VIRTGPU_CONTEXT_PARAM_CAPSET_ID, VIRTGPU_CONTEXT_PARAM_NUM_RINGS,
            VIRTGPU_EXECBUF_FENCE_FD_OUT, VIRTGPU_EXECBUF_RING_IDX,
        };
        use std::sync::Mutex as StdMutex;

        use crate::exec::{SignalTimeline as _, Timeline as _, TimelineSource};
        use crate::gpu::{Gpu3dService, gpu3d_channels, serve_control, serve_submit};
        use crate::test_support::UnsupportedStorage;
        use crate::{
            BOOT_DEVICE, BootFs, ContainerConfig, ContainerId, ContainerMountSharing,
            ContainerMountSpec, EmbeddedBootFs, GuestIsa, LinuxContainer, MountTable, Namespace,
            SharedOwner,
        };

        struct BridgeGpuState {
            next_ctx: u32,
            next_blob: u32,
            destroyed_blobs: Vec<u32>,
            pending_fences: Vec<oneshot::Sender<Gpu3dResult<()>>>,
        }

        #[derive(Clone)]
        struct BridgeFakeGpu3d {
            caps: Gpu3dCapabilities,
            state: Arc<StdMutex<BridgeGpuState>>,
        }

        impl BridgeFakeGpu3d {
            fn new() -> Self {
                Self {
                    caps: Gpu3dCapabilities {
                        renders: true,
                        blobs: true,
                        host_visible: true,
                        context_init: true,
                        cross_device: true,
                        blob_alignment: NonZeroU32::new(4096),
                    },
                    state: Arc::new(StdMutex::new(BridgeGpuState {
                        next_ctx: 1,
                        next_blob: 200,
                        destroyed_blobs: Vec::new(),
                        pending_fences: Vec::new(),
                    })),
                }
            }

            fn retire_all(&self) {
                let waiters = core::mem::take(&mut self.state.lock().unwrap().pending_fences);
                for tx in waiters {
                    let _ = tx.send(Ok(()));
                }
            }

            fn destroyed_blobs(&self) -> Vec<u32> {
                self.state.lock().unwrap().destroyed_blobs.clone()
            }
        }

        impl Gpu3d for BridgeFakeGpu3d {
            fn capabilities(&self) -> Gpu3dCapabilities {
                self.caps
            }

            async fn capsets(&self) -> Gpu3dResult<CapsetList> {
                let mut list = CapsetList::new();
                list.push(CapsetInfo {
                    id: CapsetId::VENUS,
                    max_version: 0,
                    max_size: 16,
                });
                Ok(list)
            }

            async fn capset(
                &self,
                _id: CapsetId,
                _version: u32,
                out: &mut [u8],
            ) -> Gpu3dResult<usize> {
                let len = out.len().min(16);
                out[..len].fill(0x5a);
                Ok(len)
            }

            async fn create_context(
                &self,
                _capset: CapsetId,
                _rings: RingCount,
                _name: ContextName,
            ) -> Gpu3dResult<ContextId> {
                let mut st = self.state.lock().unwrap();
                let id = ContextId::new(st.next_ctx);
                st.next_ctx += 1;
                Ok(id)
            }

            async fn destroy_context(&self, _context: ContextId) -> Gpu3dResult<()> {
                Ok(())
            }

            async fn create_blob(&self, _request: BlobRequest<'_>) -> Gpu3dResult<BlobId> {
                let mut st = self.state.lock().unwrap();
                let id = BlobId::new(st.next_blob);
                st.next_blob += 1;
                Ok(id)
            }

            async fn destroy_blob(&self, blob: BlobId) -> Gpu3dResult<()> {
                self.state.lock().unwrap().destroyed_blobs.push(blob.raw());
                Ok(())
            }

            async fn map_blob(&self, _blob: BlobId) -> Gpu3dResult<DeviceRegion> {
                Ok(DeviceRegion {
                    physical: PhysicalRange {
                        start: 0x9000_0000,
                        bytes: 64 * 1024,
                    },
                    attributes: DeviceRegionAttributes::WRITE_COMBINING_MEMORY,
                })
            }

            async fn unmap_blob(&self, _blob: BlobId) -> Gpu3dResult<()> {
                Ok(())
            }

            async fn attach_resource(&self, _context: ContextId, _blob: BlobId) -> Gpu3dResult<()> {
                Ok(())
            }

            async fn detach_resource(&self, _context: ContextId, _blob: BlobId) -> Gpu3dResult<()> {
                Ok(())
            }

            async fn submit<'a, Posted>(
                &'a self,
                submission: Submission<'a>,
                posted: &'a mut Posted,
            ) -> Gpu3dResult<()>
            where
                Posted: FnMut() + Send,
            {
                let _ = match submission.commands {
                    CommandStream::Inline(slice) => slice.len(),
                    CommandStream::Pages(range) => range.bytes as usize,
                };
                let rx = if submission.fence.is_some() {
                    let (tx, rx) = oneshot::channel();
                    self.state.lock().unwrap().pending_fences.push(tx);
                    Some(rx)
                } else {
                    None
                };
                posted();
                if let Some(rx) = rx {
                    rx.await.unwrap_or(Ok(()))
                } else {
                    Ok(())
                }
            }

            async fn fences(
                &self,
                _context: ContextId,
                _ring: RingIndex,
                after: FenceId,
            ) -> Gpu3dResult<FenceId> {
                Ok(after)
            }
        }

        let _pool_turn = crate::memory::test_pool::serialise();
        let (listener, connector) = crate::ipc_listener(4);

        let boot_fs = BootFs::new(EmbeddedBootFs::new(&[], &[]), BOOT_DEVICE);
        let ns = Namespace::<UnsupportedStorage>::new(MountTable::new(boot_fs, 4));
        let mut root_auth = ProcessAuthority::root();
        root_auth.grant_device_classes(crate::DeviceClassRights::GPU);
        let container = Arc::new(
            poll_ready(LinuxContainer::create(
                ContainerId::new(NonZeroU64::new(501).unwrap()),
                &root_auth,
                &ns,
                root_auth.clone(),
                ContainerConfig {
                    root: ContainerMountSpec {
                        source_path: String::from("/"),
                        target_path: String::from("/"),
                        rights: DirectoryAuthorityRights::READ
                            | DirectoryAuthorityRights::WRITE
                            | DirectoryAuthorityRights::EXECUTE,
                        sharing: ContainerMountSharing::Shared,
                    },
                    mounts: Vec::new(),
                    shared_owner: SharedOwner { uid: 0, gid: 0 },
                    credentials: Credentials::root(),
                    hostname: UtsField::from_bytes(b"gpu-bridge-box").unwrap(),
                    domainname: UtsField::from_bytes(b"").unwrap(),
                    socket_bridges: alloc::vec![crate::ContainerSocketBridge {
                        path: String::from("/run/wayland-0"),
                        connector,
                    }],
                },
            ))
            .expect("create GPU container with socket bridge"),
        );
        container.set_gpu_3d_available(true);

        let fake_gpu = BridgeFakeGpu3d::new();
        let (gpu_shared, gpu_control, gpu_submit) = gpu3d_channels(fake_gpu.capabilities());
        let gpu_service = Gpu3dService::from_shared(gpu_shared.clone());

        let cpu = NativeTestCpu {
            isa: helios_hal::native::InstructionSet::X86_64,
            user_end: 1usize << 32,
        };
        let executor = crate::Executor::new(
            crate::ExecutorGroup::new(crate::test_support::single_node_pool(1)),
            ProgressCounter::new(),
            ProcessorId::new(0),
        );
        let spawner = executor.spawner(cpu.clone());
        let timer = executor.timer(cpu.clone());
        let runtime_state: HostRuntimeState<
            NativeTestCpu,
            crate::test_support::TestNetworkService,
            UnsupportedStorage,
            crate::NoVsock,
        > = crate::RuntimeState::new(
            cpu.timebase(),
            1,
            0,
            crate::BootPayload::for_tests(),
            GuestIsa::for_build_target(
                crate::test_support::TestCpu::with_entropy(0).native_feature_probe(),
            ),
        );
        runtime_state.install_root_entropy(triomphe::Arc::new(
            crate::RootEntropy::from_platform(
                &cpu,
                None,
                None,
                crate::MachineGeneration::new(None),
            )
            .expect("test CPU has entropy"),
        ));
        runtime_state.install_gpu3d_service(gpu_service);

        let instance_registry = crate::InstanceRegistry::new();
        let launched_instance = instance_registry.register("linux-gpu-bridge-client", 1);
        let instance_id = launched_instance.id();
        let instance_spawner =
            spawner.instance_spawner(crate::TaskFunding::Instance, &launched_instance);

        let space = Arc::new(cpu.create_space().expect("create test space"));
        let user = cpu.user_range();
        let native_spaces = crate::NativeSpaceRegistry::new();
        let swap_registration = Arc::new(native_spaces.register(
            Arc::clone(&space),
            crate::MemoryOwner::new(instance_id.raw()),
            0,
        ));

        let pid = NonZeroU32::new(9).unwrap();
        let mut process = Process::<
            LinuxResources<crate::test_support::TestNetworkService, crate::NoVsock>,
        >::new(Abi::X86_64, pid, 0x10_0000);

        let exec_context = ProgramExecContext {
            cpu: cpu.clone(),
            timer: timer.clone(),
            spawner: spawner.clone(),
            runtime_state: runtime_state.clone(),
            instance_registry,
            parent_instance_id: None,
            read_serial: |_, _| {},
            write_serial: crate::DebugSerialWriter::of::<super::test_store::DiscardPort>(),
        };
        let output_mode = OutputMode::Serial;
        let tty = LinuxTtyState::new(&root_auth, &output_mode, instance_id);
        let shared = Arc::new(LinuxShared {
            cpu: cpu.clone(),
            timer,
            spawner: instance_spawner,
            runtime_state: runtime_state.clone(),
            exec_runtime: LinuxExecRuntime {
                exec_context,
                native_spaces,
                wasm: None,
            },
            read_serial: |_, _| {},
            write_serial: crate::DebugSerialWriter::of::<super::test_store::DiscardPort>(),
            output_mode,
            launched_instance,
            signal_state: WasixSignalState::new(),
            container: Arc::clone(&container),
            namespaces: container.namespaces_root().root_set(),
            user_ns_handle: process.user_ns_handle(),
            pid_chain: process.pid_chain().to_vec(),
            proc_entries: alloc::vec![(container.proc_registry().clone(), pid.get(), 0)],
            unix_sockets: LinuxUnixSocketRegistry::new(),
            grants: LinuxGrants::derive(&root_auth),
            pid,
            ppid: 0,
            exe_path: String::from("/bin/vk-client"),
            argv: alloc::vec![String::from("/bin/vk-client")],
            env: Vec::new(),
            auxv: Vec::new(),
            cwd_handle: process.cwd_handle(),
            descriptors_handle: process.descriptors_handle(),
            credentials_handle: process.credentials_handle(),
            maps_source: process.maps_source(),
            proc_signals: process.process_signals(),
            tty: spin::Mutex::new(tty),
            serial_peek: spin::Mutex::new(Vec::new()),
            clock: spin::Mutex::new(crate::KernelClock::new(cpu.clone(), runtime_state)),
            abi: Abi::X86_64,
            registers: Abi::X86_64.system_call_registers(),
            user,
            stack_top: 0x80_0000,
            stack_base: 0x70_0000,
            image_end: 0x10_0000,
            sigreturn_trampoline: 0,
            maps: spin::Mutex::new(Vec::new()),
            space: Arc::clone(&space),
            swap_registration,
            shared_mem: Arc::new(spin::Mutex::new(SharedMemoryTable::new())),
            process_cpu_ticks: AtomicU64::new(0),
            process_sys_ticks: AtomicU64::new(0),
            peak_rss_kib: AtomicU64::new(0),
            syslog_cursor: spin::Mutex::new(0),
            syslog_clear_after: AtomicU64::new(0),
            fatal_error: spin::Mutex::new(None),
            exec_handoff: spin::Mutex::new(None),
            running_tasks: AtomicUsize::new(0),
            tasks_drained: helios_sync::Notify::new(),
        });
        let mut platform = LinuxThreadPlatform::new(Arc::clone(&shared), pid);
        let mut thread = DummyThread;

        let scratch = 0x20_0000u64;
        space
            .map(
                VirtRange::new(VirtAddr::new(scratch as usize), 16 * PhysFrame::SIZE),
                &[],
                PageFlags::READ | PageFlags::WRITE,
            )
            .expect("map scratch");

        const SYS_CLOSE: u64 = 3;
        const SYS_POLL: u64 = 7;
        const SYS_IOCTL: u64 = 16;
        const SYS_SOCKET: u64 = 41;
        const SYS_CONNECT: u64 = 42;
        const SYS_SENDMSG: u64 = 46;
        const SYS_RECVMSG: u64 = 47;
        const SYS_FCNTL: u64 = 72;
        const SYS_OPENAT: u64 = 257;

        const AF_UNIX: u64 = 1;
        const SOCK_STREAM: u64 = 1;
        const SOL_SOCKET: u64 = 1;
        const SCM_RIGHTS: i32 = 1;
        const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;
        const F_GETFD: u64 = 1;
        const FD_CLOEXEC: u64 = 1;
        const AT_FDCWD: u64 = (-100i64) as u64;
        const O_RDWR: u64 = 2;
        const O_CLOEXEC: u64 = 0o200_0000;
        const POLLIN: i16 = 0x0001;

        let neg = |errno: u64| errno.wrapping_neg();
        let write_mem = |addr: u64, bytes: &[u8]| {
            space
                .write(VirtAddr::new(addr as usize), bytes)
                .expect("write test guest memory");
        };
        let read_mem = |addr: u64, len: usize| -> Vec<u8> {
            let mut buf = alloc::vec![0u8; len];
            space
                .read(VirtAddr::new(addr as usize), &mut buf)
                .expect("read test guest memory");
            buf
        };

        let gpu_cpu = crate::test_support::TestCpu::without_entropy();
        let work = Box::pin(async {
            let dispatch_sys = async |proc: &mut Process<
                LinuxResources<crate::test_support::TestNetworkService, crate::NoVsock>,
            >,
                                      plat: &mut LinuxThreadPlatform<
                NativeTestCpu,
                crate::test_support::TestNetworkService,
                crate::test_support::UnsupportedStorage,
                crate::NoVsock,
                NativeSpace<DummyTables>,
            >,
                                      thr: &mut DummyThread,
                                      number: u64,
                                      arguments: [u64; 6]|
                   -> u64 {
                let mut memory = shared.linux_memory(None);
                match Box::pin(syscall::dispatch(
                    proc,
                    Call { number, arguments },
                    &mut memory,
                    thr,
                    plat,
                ))
                .await
                {
                    ControlFlow::Continue(SyscallOutcome::Return(value)) => value,
                    other => panic!("unexpected syscall outcome for #{number}: {other:?}"),
                }
            };

            // 1. Connect Linux client to granted `/run/wayland-0` bridge.
            let sock_fd = dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_SOCKET,
                [AF_UNIX, SOCK_STREAM, 0, 0, 0, 0],
            )
            .await;
            assert!((sock_fd as i64) >= 0);
            let sa_addr = scratch;
            let path = b"/run/wayland-0";
            let mut sa = alloc::vec![0u8; 2 + path.len() + 1];
            sa[0..2].copy_from_slice(&(AF_UNIX as u16).to_le_bytes());
            sa[2..2 + path.len()].copy_from_slice(path);
            write_mem(sa_addr, &sa);
            assert_eq!(
                dispatch_sys(
                    &mut process,
                    &mut platform,
                    &mut thread,
                    SYS_CONNECT,
                    [sock_fd, sa_addr, sa.len() as u64, 0, 0, 0],
                )
                .await,
                0
            );
            let server = listener
                .accept()
                .await
                .expect("accept")
                .expect("server endpoint");

            // 2. Open `/dev/dri/renderD128`, init Venus context, create a 16 KiB blob,
            //    submit a fenced execbuffer (producing an out sync_file + timeline syncobj),
            //    and export PRIME dma-buf + syncobj fds.
            let path_addr = scratch + 0x100;
            write_mem(path_addr, b"/dev/dri/renderD128\0");
            let drm_fd = dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_OPENAT,
                [AT_FDCWD, path_addr, O_RDWR | O_CLOEXEC, 0, 0, 0],
            )
            .await;
            assert!((drm_fd as i64) >= 0, "open renderD128 failed: {drm_fd}");

            let params_addr = scratch + 0x200;
            let mut ctx_params = [0u8; 32];
            ctx_params[0..8].copy_from_slice(&VIRTGPU_CONTEXT_PARAM_CAPSET_ID.to_le_bytes());
            ctx_params[8..16].copy_from_slice(&4u64.to_le_bytes());
            ctx_params[16..24].copy_from_slice(&VIRTGPU_CONTEXT_PARAM_NUM_RINGS.to_le_bytes());
            ctx_params[24..32].copy_from_slice(&2u64.to_le_bytes());
            write_mem(params_addr, &ctx_params);
            let ci_addr = scratch + 0x240;
            let mut ci = [0u8; 16];
            ci[0..4].copy_from_slice(&2u32.to_le_bytes());
            ci[8..16].copy_from_slice(&params_addr.to_le_bytes());
            write_mem(ci_addr, &ci);
            assert_eq!(
                dispatch_sys(
                    &mut process,
                    &mut platform,
                    &mut thread,
                    SYS_IOCTL,
                    [
                        drm_fd,
                        DRM_IOCTL_VIRTGPU_CONTEXT_INIT as u64,
                        ci_addr,
                        0,
                        0,
                        0
                    ],
                )
                .await,
                0
            );

            let cb_addr = scratch + 0x280;
            let mut cb = [0u8; 48];
            cb[0..4].copy_from_slice(&VIRTGPU_BLOB_MEM_HOST3D.to_le_bytes());
            cb[4..8].copy_from_slice(&VIRTGPU_BLOB_FLAG_USE_SHAREABLE.to_le_bytes());
            cb[16..24].copy_from_slice(&16384u64.to_le_bytes());
            cb[40..48].copy_from_slice(&1u64.to_le_bytes());
            write_mem(cb_addr, &cb);
            assert_eq!(
                dispatch_sys(
                    &mut process,
                    &mut platform,
                    &mut thread,
                    SYS_IOCTL,
                    [
                        drm_fd,
                        DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB as u64,
                        cb_addr,
                        0,
                        0,
                        0,
                    ],
                )
                .await,
                0
            );
            let cb_out = read_mem(cb_addr, 48);
            let bo_handle = u32::from_le_bytes(cb_out[8..12].try_into().unwrap());
            let res_handle = u32::from_le_bytes(cb_out[12..16].try_into().unwrap());

            // Create timeline syncobj for explicit release / acquire testing.
            let sc_addr = scratch + 0x2e0;
            write_mem(sc_addr, &[0u8; 8]);
            assert_eq!(
                dispatch_sys(
                    &mut process,
                    &mut platform,
                    &mut thread,
                    SYS_IOCTL,
                    [drm_fd, DRM_IOCTL_SYNCOBJ_CREATE as u64, sc_addr, 0, 0, 0],
                )
                .await,
                0
            );
            let syncobj_handle = u32::from_le_bytes(read_mem(sc_addr, 4).try_into().unwrap());

            // Submit fenced execbuffer targeting `bo_handle` and producing an out sync_file fd.
            let bo_list_addr = scratch + 0x300;
            write_mem(bo_list_addr, &bo_handle.to_le_bytes());
            let cmd_addr = scratch + 0x310;
            write_mem(cmd_addr, &[1, 2, 3, 4]);
            let eb_addr = scratch + 0x340;
            let mut eb = [0u8; 64];
            eb[0..4].copy_from_slice(
                &(VIRTGPU_EXECBUF_FENCE_FD_OUT | VIRTGPU_EXECBUF_RING_IDX).to_le_bytes(),
            );
            eb[4..8].copy_from_slice(&4u32.to_le_bytes());
            eb[8..16].copy_from_slice(&cmd_addr.to_le_bytes());
            eb[16..24].copy_from_slice(&bo_list_addr.to_le_bytes());
            eb[24..28].copy_from_slice(&1u32.to_le_bytes());
            eb[28..32].copy_from_slice(&(-1i32).to_le_bytes());
            eb[32..36].copy_from_slice(&0u32.to_le_bytes());
            write_mem(eb_addr, &eb);
            assert_eq!(
                dispatch_sys(
                    &mut process,
                    &mut platform,
                    &mut thread,
                    SYS_IOCTL,
                    [
                        drm_fd,
                        DRM_IOCTL_VIRTGPU_EXECBUFFER as u64,
                        eb_addr,
                        0,
                        0,
                        0
                    ],
                )
                .await,
                0
            );
            let out_fence_fd = i32::from_le_bytes(read_mem(eb_addr + 28, 4).try_into().unwrap());
            assert!(out_fence_fd >= 3);

            // Export PRIME dma-buf fd.
            let ph_addr = scratch + 0x3a0;
            let mut ph = [0u8; 12];
            ph[0..4].copy_from_slice(&bo_handle.to_le_bytes());
            ph[4..8].copy_from_slice(&(DRM_CLOEXEC | DRM_RDWR).to_le_bytes());
            write_mem(ph_addr, &ph);
            assert_eq!(
                dispatch_sys(
                    &mut process,
                    &mut platform,
                    &mut thread,
                    SYS_IOCTL,
                    [
                        drm_fd,
                        DRM_IOCTL_PRIME_HANDLE_TO_FD as u64,
                        ph_addr,
                        0,
                        0,
                        0,
                    ],
                )
                .await,
                0
            );
            let dmabuf_fd = i32::from_le_bytes(read_mem(ph_addr + 8, 4).try_into().unwrap());
            assert!(dmabuf_fd >= 3);

            // Exercise DMA_BUF_IOCTL_IMPORT_SYNC_FILE on the exported dma-buf.
            let imp_addr = scratch + 0x3c0;
            let mut imp = [0u8; 8];
            imp[0..4].copy_from_slice(&(DMA_BUF_SYNC_RW as u32).to_le_bytes());
            imp[4..8].copy_from_slice(&out_fence_fd.to_le_bytes());
            write_mem(imp_addr, &imp);
            assert_eq!(
                dispatch_sys(
                    &mut process,
                    &mut platform,
                    &mut thread,
                    SYS_IOCTL,
                    [
                        dmabuf_fd as u64,
                        DMA_BUF_IOCTL_IMPORT_SYNC_FILE as u64,
                        imp_addr,
                        0,
                        0,
                        0,
                    ],
                )
                .await,
                0
            );

            // Export syncobj fd (flags == 0 -> DrmFd::SyncObj).
            let sh_addr = scratch + 0x3e0;
            let mut sh = [0u8; 16];
            sh[0..4].copy_from_slice(&syncobj_handle.to_le_bytes());
            write_mem(sh_addr, &sh);
            assert_eq!(
                dispatch_sys(
                    &mut process,
                    &mut platform,
                    &mut thread,
                    SYS_IOCTL,
                    [
                        drm_fd,
                        DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD as u64,
                        sh_addr,
                        0,
                        0,
                        0,
                    ],
                )
                .await,
                0
            );
            let syncobj_fd = i32::from_le_bytes(read_mem(sh_addr + 8, 4).try_into().unwrap());
            assert!(syncobj_fd >= 3);

            // Helper to assemble `sendmsg` with `SCM_RIGHTS`.
            let msghdr_addr = scratch + 0x500;
            let iov_addr = scratch + 0x580;
            let cmsg_addr = scratch + 0x600;
            let data_addr = scratch + 0x700;
            let build_sendmsg = |payload: &[u8], fds: &[i32]| {
                write_mem(data_addr, payload);
                let mut iov = [0u8; 16];
                iov[0..8].copy_from_slice(&data_addr.to_le_bytes());
                iov[8..16].copy_from_slice(&(payload.len() as u64).to_le_bytes());
                write_mem(iov_addr, &iov);

                let cmsg_len = 16 + fds.len() * 4;
                let padded_len = (cmsg_len + 7) & !7;
                let mut cmsg = alloc::vec![0u8; padded_len];
                cmsg[0..8].copy_from_slice(&(cmsg_len as u64).to_le_bytes());
                cmsg[8..12].copy_from_slice(&(SOL_SOCKET as i32).to_le_bytes());
                cmsg[12..16].copy_from_slice(&SCM_RIGHTS.to_le_bytes());
                for (idx, &fd) in fds.iter().enumerate() {
                    cmsg[16 + idx * 4..16 + (idx + 1) * 4].copy_from_slice(&fd.to_le_bytes());
                }
                write_mem(cmsg_addr, &cmsg);

                let mut hdr = [0u8; 56];
                hdr[16..24].copy_from_slice(&iov_addr.to_le_bytes());
                hdr[24..32].copy_from_slice(&1u64.to_le_bytes());
                hdr[32..40].copy_from_slice(&cmsg_addr.to_le_bytes());
                hdr[40..48].copy_from_slice(&(padded_len as u64).to_le_bytes());
                write_mem(msghdr_addr, &hdr);
            };

            // 3. Security check: smuggling `/dev/dri/renderD128` via SCM_RIGHTS is
            //    refused atomically with EOPNOTSUPP and leaks zero bytes.
            build_sendmsg(b"smuggle-drm", &[drm_fd as i32]);
            assert_eq!(
                dispatch_sys(
                    &mut process,
                    &mut platform,
                    &mut thread,
                    SYS_SENDMSG,
                    [sock_fd, msghdr_addr, 0, 0, 0, 0],
                )
                .await,
                neg(95), // EOPNOTSUPP
            );
            assert!(!server.readiness().readable);

            // 4. Send [dmabuf_fd, out_fence_fd, syncobj_fd] over `/run/wayland-0` -> Wasm!
            build_sendmsg(b"wl-dmabuf", &[dmabuf_fd, out_fence_fd, syncobj_fd]);
            assert_eq!(
                dispatch_sys(
                    &mut process,
                    &mut platform,
                    &mut thread,
                    SYS_SENDMSG,
                    [sock_fd, msghdr_addr, 0, 0, 0, 0],
                )
                .await,
                9
            );
            let msg = server
                .recv_message(64)
                .await
                .expect("Wasm recv_message")
                .expect("dmabuf message");
            assert_eq!(&msg.bytes[..], b"wl-dmabuf");
            assert_eq!(msg.attachments.len(), 3);
            let mut it = msg.attachments.into_iter();
            let crate::IpcAttachment::GpuBuffer(gpu_buf) = it.next().unwrap() else {
                panic!("expected GpuBuffer");
            };
            let crate::IpcAttachment::Timeline(acquire_tl) = it.next().unwrap() else {
                panic!("expected Timeline");
            };
            let crate::IpcAttachment::SignalSource(syncobj_src) = it.next().unwrap() else {
                panic!("expected SignalSource");
            };

            assert_eq!(gpu_buf.size(), 16384);
            assert_eq!(gpu_buf.blob_id().raw(), res_handle);

            // Mint a validated `GpuImage` (as `wayland-bridge` does from `zwp_linux_dmabuf_v1`).
            let gpu_img = gpu_buf
                .image(
                    DisplayMode {
                        width: 64,
                        height: 64,
                    },
                    PixelFormat::Bgra8888,
                    0,
                    256,
                )
                .expect("64x64 BGRA fits in 16384 bytes");
            assert_eq!(gpu_img.layout().blob.raw(), res_handle);

            // Close Linux dmabuf_fd and out_fence_fd; retire GPU fence -> Wasm acquire timeline wakes!
            assert_eq!(
                dispatch_sys(
                    &mut process,
                    &mut platform,
                    &mut thread,
                    SYS_CLOSE,
                    [dmabuf_fd as u64, 0, 0, 0, 0, 0],
                )
                .await,
                0
            );
            assert_eq!(
                dispatch_sys(
                    &mut process,
                    &mut platform,
                    &mut thread,
                    SYS_CLOSE,
                    [out_fence_fd as u64, 0, 0, 0, 0, 0],
                )
                .await,
                0
            );
            assert_eq!(acquire_tl.value(), Ok(0));
            fake_gpu.retire_all();
            for _ in 0..8 {
                crate::yield_now().await;
            }
            assert_eq!(acquire_tl.value(), Ok(1));
            acquire_tl.wait(1).await.unwrap();

            // Wasm signaling the imported syncobj advances Linux DRM_IOCTL_SYNCOBJ_QUERY!
            syncobj_src.signal(4).unwrap();
            let handles_addr = scratch + 0x420;
            let points_addr = scratch + 0x430;
            let q_addr = scratch + 0x440;
            write_mem(handles_addr, &syncobj_handle.to_le_bytes());
            write_mem(points_addr, &0u64.to_le_bytes());
            let mut q = [0u8; 24];
            q[0..8].copy_from_slice(&handles_addr.to_le_bytes());
            q[8..16].copy_from_slice(&points_addr.to_le_bytes());
            q[16..20].copy_from_slice(&1u32.to_le_bytes());
            write_mem(q_addr, &q);
            assert_eq!(
                dispatch_sys(
                    &mut process,
                    &mut platform,
                    &mut thread,
                    SYS_IOCTL,
                    [drm_fd, DRM_IOCTL_SYNCOBJ_QUERY as u64, q_addr, 0, 0, 0],
                )
                .await,
                0
            );
            assert_eq!(
                u64::from_le_bytes(read_mem(points_addr, 8).try_into().unwrap()),
                4
            );

            // 5. Reverse direction: Wasm sends a release Timeline (like `image-surface.present`'s
            //    returned `retired` timeline) -> Linux `recvmsg(MSG_CMSG_CLOEXEC)` receives a
            //    `DrmSyncFile` fd waitable via `poll` and `SYNC_IOC_FILE_INFO`!
            let release_src = TimelineSource::new(0);
            server
                .send_message(
                    b"release",
                    alloc::vec![crate::IpcAttachment::Timeline(release_src.reader())],
                )
                .await
                .expect("Wasm send release fence");

            let mut iov = [0u8; 16];
            iov[0..8].copy_from_slice(&data_addr.to_le_bytes());
            iov[8..16].copy_from_slice(&64u64.to_le_bytes());
            write_mem(iov_addr, &iov);
            write_mem(cmsg_addr, &[0u8; 64]);
            let mut hdr = [0u8; 56];
            hdr[16..24].copy_from_slice(&iov_addr.to_le_bytes());
            hdr[24..32].copy_from_slice(&1u64.to_le_bytes());
            hdr[32..40].copy_from_slice(&cmsg_addr.to_le_bytes());
            hdr[40..48].copy_from_slice(&64u64.to_le_bytes());
            write_mem(msghdr_addr, &hdr);

            let n = dispatch_sys(
                &mut process,
                &mut platform,
                &mut thread,
                SYS_RECVMSG,
                [sock_fd, msghdr_addr, MSG_CMSG_CLOEXEC, 0, 0, 0],
            )
            .await;
            assert_eq!(n, 7);
            assert_eq!(read_mem(data_addr, 7), b"release");
            let cmsg = read_mem(cmsg_addr, 24);
            let rel_sf_fd = i32::from_le_bytes(cmsg[16..20].try_into().unwrap()) as u64;
            assert!(rel_sf_fd >= 3);

            // FD_CLOEXEC honored.
            assert_eq!(
                dispatch_sys(
                    &mut process,
                    &mut platform,
                    &mut thread,
                    SYS_FCNTL,
                    [rel_sf_fd, F_GETFD, 0, 0, 0, 0],
                )
                .await,
                FD_CLOEXEC
            );

            // Before compositor signals release: poll(0) returns 0 and SYNC_IOC_FILE_INFO status == 0.
            let pfd_addr = scratch + 0x480;
            let mut pfd = [0u8; 8];
            pfd[0..4].copy_from_slice(&(rel_sf_fd as i32).to_le_bytes());
            pfd[4..6].copy_from_slice(&POLLIN.to_le_bytes());
            write_mem(pfd_addr, &pfd);
            assert_eq!(
                dispatch_sys(
                    &mut process,
                    &mut platform,
                    &mut thread,
                    SYS_POLL,
                    [pfd_addr, 1, 0, 0, 0, 0],
                )
                .await,
                0
            );
            let sfi_addr = scratch + 0x4a0;
            write_mem(sfi_addr, &[0u8; 56]);
            assert_eq!(
                dispatch_sys(
                    &mut process,
                    &mut platform,
                    &mut thread,
                    SYS_IOCTL,
                    [rel_sf_fd, SYNC_IOC_FILE_INFO as u64, sfi_addr, 0, 0, 0],
                )
                .await,
                0
            );
            assert_eq!(
                i32::from_le_bytes(read_mem(sfi_addr + 32, 4).try_into().unwrap()),
                0
            );

            // Compositor signals release fence to 1 -> poll immediately returns POLLIN and status == 1!
            release_src.signal(1).unwrap();
            assert_eq!(
                dispatch_sys(
                    &mut process,
                    &mut platform,
                    &mut thread,
                    SYS_POLL,
                    [pfd_addr, 1, 0, 0, 0, 0],
                )
                .await,
                1
            );
            assert_eq!(
                i16::from_le_bytes(read_mem(pfd_addr + 6, 2).try_into().unwrap()) & POLLIN,
                POLLIN
            );
            write_mem(sfi_addr, &[0u8; 56]);
            assert_eq!(
                dispatch_sys(
                    &mut process,
                    &mut platform,
                    &mut thread,
                    SYS_IOCTL,
                    [rel_sf_fd, SYNC_IOC_FILE_INFO as u64, sfi_addr, 0, 0, 0],
                )
                .await,
                0
            );
            assert_eq!(
                i32::from_le_bytes(read_mem(sfi_addr + 32, 4).try_into().unwrap()),
                1
            );

            // 6. Close `/dev/dri/renderD128` while `gpu_img` is still held: blob stays pinned;
            //    once `gpu_buf` and `gpu_img` drop, virtio-gpu cleanly destroys the blob!
            assert_eq!(
                dispatch_sys(
                    &mut process,
                    &mut platform,
                    &mut thread,
                    SYS_CLOSE,
                    [drm_fd, 0, 0, 0, 0, 0],
                )
                .await,
                0
            );
            for _ in 0..8 {
                crate::yield_now().await;
            }
            assert!(
                !fake_gpu.destroyed_blobs().contains(&res_handle),
                "blob must stay pinned while presented GpuImage is alive"
            );
            drop(gpu_buf);
            drop(gpu_img);
            for _ in 0..16 {
                crate::yield_now().await;
            }
            assert!(
                fake_gpu.destroyed_blobs().contains(&res_handle),
                "blob must be destroyed once last GpuImage drops"
            );
        });

        futures_lite::future::block_on(async {
            let servers = pin!(async {
                futures::future::join(
                    serve_control(&fake_gpu, &gpu_shared, &gpu_control),
                    serve_submit(&fake_gpu, &gpu_submit, &gpu_cpu),
                )
                .await;
            });
            futures_lite::future::or(
                async {
                    let _: () = work.await;
                    Some(())
                },
                async {
                    servers.await;
                    None
                },
            )
            .await
            .expect("GPU servers must stay alive during test");
        });
        drop(executor);
    }
}
