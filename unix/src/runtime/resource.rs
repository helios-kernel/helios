use crate::{
    DescriptorSlots, Epoll, EventFd, FifoReadWrite, FifoReader, FifoWriter, InotifyWatcher,
    NoInotify, NsFd, OpenFile, PidFd, PseudoDevice, PtyMaster, PtySlave, ReadinessEpoch, SignalFd,
    Socket, SocketNetwork, TimerFd,
};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use bytes::Bytes;
use core::sync::atomic::{AtomicU16, Ordering};
use helios_sync::{ByteReader, ByteWriter};
/// Shared open-file-description status flags stored in
/// [`FileDescriptorEntry::fdflags`].
///
/// The low five bits match the WASI Preview 1 `fdflags` layout so descriptors
/// inherited across WASIX and native Linux processes share the same status
/// flags without translation loss; higher bits hold Linux-only status flags.
pub const FDFLAG_APPEND: u16 = 1 << 0;
pub const FDFLAG_DSYNC: u16 = 1 << 1;
pub const FDFLAG_NONBLOCK: u16 = 1 << 2;
pub const FDFLAG_RSYNC: u16 = 1 << 3;
pub const FDFLAG_SYNC: u16 = 1 << 4;
pub const FDFLAG_NOATIME: u16 = 1 << 5;
pub const FDFLAG_DIRECT: u16 = 1 << 6;
/// `O_PATH`: path-only descriptor; cannot perform I/O or seek, but may serve
/// as a `dirfd` and answer `fstat`, `fchdir`, `fcntl`, `readlinkat`, and `close`.
pub const FDFLAG_PATH: u16 = 1 << 7;

struct OpenDescriptionInner {
    fdflags: AtomicU16,
}

/// Shared POSIX open file description identity and status flags.
///
/// Duplicating a descriptor clones this handle so all slots referring to the
/// same open file description share its flags and identity. Once the last
/// descriptor referring to it closes, weak [`OpenDescriptionToken`] handles
/// observe [`OpenDescriptionToken::is_alive`] as `false`.
#[derive(Clone)]
pub struct OpenDescription(Arc<OpenDescriptionInner>);

impl OpenDescription {
    pub fn new() -> Self {
        Self(Arc::new(OpenDescriptionInner {
            fdflags: AtomicU16::new(0),
        }))
    }

    pub fn token(&self) -> OpenDescriptionToken {
        OpenDescriptionToken(Arc::downgrade(&self.0))
    }

    pub fn fdflags(&self) -> u16 {
        self.0.fdflags.load(Ordering::Acquire)
    }

    pub fn set_fdflags(&self, flags: u16) {
        self.0.fdflags.store(flags, Ordering::Release);
    }

    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Default for OpenDescription {
    fn default() -> Self {
        Self::new()
    }
}

/// Weak identity token for one POSIX open file description.
///
/// Holding a weak reference keeps the allocation address unique for the token's
/// lifetime without keeping the underlying descriptor open, so a later open
/// file description that reuses the same descriptor number cannot match a stale
/// registration.
#[derive(Clone)]
pub struct OpenDescriptionToken(Weak<OpenDescriptionInner>);

impl OpenDescriptionToken {
    /// True while at least one descriptor still refers to this open file
    /// description.
    pub fn is_alive(&self) -> bool {
        self.0.strong_count() > 0
    }

    /// True when `entry` refers to this exact open file description.
    pub fn matches<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher>(
        &self,
        entry: &FileDescriptorEntry<File, Net, Data, Watch>,
    ) -> bool {
        core::ptr::eq(self.0.as_ptr(), Arc::as_ptr(&entry.description.0))
    }
}

impl PartialEq for OpenDescriptionToken {
    fn eq(&self, other: &Self) -> bool {
        Weak::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for OpenDescriptionToken {}

impl core::fmt::Debug for OpenDescriptionToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenDescriptionToken")
            .field("ptr", &self.0.as_ptr())
            .field("alive", &self.is_alive())
            .finish()
    }
}

/// One open file description transferred via `AF_UNIX` `SCM_RIGHTS`.
///
/// Carries the underlying descriptor and its shared [`OpenDescription`]
/// (status flags and open-file-description identity), deliberately excluding
/// the sender's per-slot `close_on_exec` flag so the receiver applies its own
/// `MSG_CMSG_CLOEXEC` setting without altering access rights or mount bounds.
#[derive(Clone)]
pub struct PassedDescriptor<
    File: Clone,
    Net: SocketNetwork,
    Data: Clone,
    Watch: InotifyWatcher = NoInotify,
> {
    pub descriptor: FileDescriptor<File, Net, Data, Watch>,
    pub description: OpenDescription,
}

/// ABI-independent descriptor resources. The file adapter provides the
/// platform's backing file object and `Net` the network its sockets live
/// on; UNIX object ownership, sockets included, is common to every ABI.
///
/// One entry is one descriptor slot. Cloning it is POSIX duplication: the
/// clone shares the open description, its status flags, for a file the
/// [`OpenFile`] that holds the node and the offset, and for a socket the
/// [`Socket`] that holds its state, options, endpoint and socket-pair carry
/// buffer; only `close_on_exec` belongs to the slot.
#[derive(Clone)]
pub struct FileDescriptorEntry<
    File: Clone,
    Net: SocketNetwork,
    Data: Clone,
    Watch: InotifyWatcher = NoInotify,
> {
    pub descriptor: FileDescriptor<File, Net, Data, Watch>,
    pub close_on_exec: bool,
    description: OpenDescription,
}

/// Ownership and mode of an anonymous `pipefs` or named FIFO inode shared by both ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PipeAttrs {
    pub dev: u64,
    pub ino: u64,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

/// Shared handle to a pipe or named FIFO's inode metadata (`fs/pipe.c`).
#[derive(Clone, Debug)]
pub struct PipeInode(Arc<spin::Mutex<PipeAttrs>>);

impl PipeInode {
    pub fn new(uid: u32, gid: u32) -> Self {
        Self::with_identity(1, 1, uid, gid, 0o600)
    }

    pub fn with_identity(dev: u64, ino: u64, uid: u32, gid: u32, mode: u32) -> Self {
        Self(Arc::new(spin::Mutex::new(PipeAttrs {
            dev,
            ino,
            uid,
            gid,
            mode: mode & 0o7777,
        })))
    }

    pub fn attrs(&self) -> PipeAttrs {
        *self.0.lock()
    }

    pub fn set_owner_and_mode(&self, uid: u32, gid: u32, mode: u32) {
        let mut attrs = self.0.lock();
        attrs.uid = uid;
        attrs.gid = gid;
        attrs.mode = mode & 0o7777;
    }

    pub fn set_mode(&self, mode: u32) {
        self.0.lock().mode = mode & 0o7777;
    }

    /// Whether `self` and `other` refer to the same underlying anonymous pipe.
    pub fn same_pipe(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Default for PipeInode {
    fn default() -> Self {
        Self::new(0, 0)
    }
}

#[derive(Clone)]
pub enum FileDescriptor<
    File: Clone,
    Net: SocketNetwork,
    Data: Clone,
    Watch: InotifyWatcher = NoInotify,
> {
    Stdin {
        carry: Bytes,
    },
    Stdout,
    Stderr,
    PipeRead {
        reader: ByteReader,
        inode: PipeInode,
    },
    PipeWrite {
        writer: ByteWriter,
        inode: PipeInode,
    },
    FifoRead(FifoReader),
    FifoWrite(FifoWriter),
    FifoReadWrite(FifoReadWrite),
    Event(EventFd),
    Timer(TimerFd),
    Signal(SignalFd),
    PidFd(PidFd),
    NsFd(NsFd),
    Preopen {
        guest_name: String,
        descriptor: File,
    },
    File(OpenFile<File>),
    NullDevice,
    PseudoDevice(PseudoDevice),
    PtyMaster(PtyMaster),
    PtySlave(PtySlave),
    Socket(Socket<Net, File, Data, Watch>),
    Epoll(Epoll<Data>),
    Inotify(Watch),
}

impl<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher>
    FileDescriptor<File, Net, Data, Watch>
{
    /// Monotonic per-direction readiness counters sampled before probing a
    /// descriptor's readiness mask for edge-triggered (`EPOLLET`) tracking.
    pub fn readiness_epoch(&self) -> ReadinessEpoch {
        match self {
            Self::PipeRead { reader, .. } => ReadinessEpoch {
                read: reader.read_generation(),
                write: 0,
            },
            Self::PipeWrite { writer, .. } => ReadinessEpoch {
                read: 0,
                write: writer.write_generation(),
            },
            Self::FifoRead(reader) => reader.readiness_epoch(),
            Self::FifoWrite(writer) => writer.readiness_epoch(),
            Self::FifoReadWrite(rw) => rw.readiness_epoch(),
            Self::Event(event) => event.readiness_epoch(),
            Self::Timer(timer) => timer.readiness_epoch(),
            Self::Signal(signal) => signal.readiness_epoch(),
            Self::PidFd(pidfd) => pidfd.readiness_epoch(),
            Self::PtyMaster(master) => master.readiness_epoch(),
            Self::PtySlave(slave) => slave.readiness_epoch(),
            Self::Socket(socket) => socket.readiness_epoch(),
            Self::Inotify(watch) => watch.readiness_epoch(),
            Self::Stdin { .. }
            | Self::Stdout
            | Self::Stderr
            | Self::Preopen { .. }
            | Self::File(_)
            | Self::NullDevice
            | Self::PseudoDevice(_)
            | Self::Epoll(_)
            | Self::NsFd(_) => ReadinessEpoch::default(),
        }
    }
}

impl<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher>
    FileDescriptorEntry<File, Net, Data, Watch>
{
    /// A slot for a new open description, with no status flags set.
    pub fn new(descriptor: FileDescriptor<File, Net, Data, Watch>, close_on_exec: bool) -> Self {
        Self {
            descriptor,
            close_on_exec,
            description: OpenDescription::new(),
        }
    }
    /// Status flags belong to the open description and are shared by dup/fork.
    /// Atomic loads/stores are lock-free; no lock spans asynchronous I/O.
    pub fn fdflags(&self) -> u16 {
        self.description.fdflags()
    }
    pub fn set_fdflags(&self, flags: u16) {
        self.description.set_fdflags(flags);
    }
    /// Weak identity token for this slot's open file description.
    pub fn open_description(&self) -> OpenDescriptionToken {
        self.description.token()
    }
    /// Clones the shared open file description for a consumer outside this
    /// table (such as a component's redirected stdout/stderr) that must observe
    /// live `O_APPEND` updates on the same open file description.
    pub fn shared_description(&self) -> OpenDescription {
        self.description.clone()
    }
    /// True when both slots refer to the same open file description.
    pub fn same_description(&self, other: &Self) -> bool {
        self.description.ptr_eq(&other.description)
    }
    /// Clones this entry's open file description for `AF_UNIX` `SCM_RIGHTS`
    /// transfer, omitting the sender's per-slot `close_on_exec` flag.
    pub fn to_passed(&self) -> PassedDescriptor<File, Net, Data, Watch> {
        PassedDescriptor {
            descriptor: self.descriptor.clone(),
            description: self.description.clone(),
        }
    }
    /// Materializes a received `SCM_RIGHTS` open file description into a new
    /// descriptor slot with `close_on_exec` set according to `MSG_CMSG_CLOEXEC`.
    pub fn from_passed(
        passed: PassedDescriptor<File, Net, Data, Watch>,
        close_on_exec: bool,
    ) -> Self {
        Self {
            descriptor: passed.descriptor,
            close_on_exec,
            description: passed.description,
        }
    }
}

/// A live `(fd, entry)` pair resolved from an [`OpenDescriptionToken`].
pub type ResolvedDescriptor<'a, File, Net, Data, Watch = NoInotify> =
    (i32, &'a FileDescriptorEntry<File, Net, Data, Watch>);

impl<File: Clone, Net: SocketNetwork, Data: Clone, Watch: InotifyWatcher>
    DescriptorSlots<FileDescriptorEntry<File, Net, Data, Watch>>
{
    /// Resolves a registered `(fd, description)` pair to its live descriptor
    /// slot. Checks `fd` in O(1) first; if `fd` was closed or reused while a
    /// duplicate (`dup`/`dup2`) still keeps the open file description alive,
    /// scans for the surviving slot.
    pub fn resolve_description(
        &self,
        fd: i32,
        description: &OpenDescriptionToken,
    ) -> Option<ResolvedDescriptor<'_, File, Net, Data, Watch>> {
        if !description.is_alive() {
            return None;
        }
        if let Some(entry) = self.get_entry(fd)
            && description.matches(entry)
        {
            return Some((fd, entry));
        }
        self.entries.iter().enumerate().find_map(|(index, slot)| {
            let entry = slot.as_ref()?;
            if description.matches(entry) {
                i32::try_from(index).ok().map(|live_fd| (live_fd, entry))
            } else {
                None
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{FileDescriptor, FileDescriptorEntry};
    use crate::{NoNetwork, OpenFile};
    use core::convert::Infallible;

    #[test]
    fn duplicate_shares_the_file_offset() {
        let entry = FileDescriptorEntry::<&str, NoNetwork, u64>::new(
            FileDescriptor::File(OpenFile::new("node")),
            false,
        );
        let duplicate = entry.clone();
        let (FileDescriptor::File(file), FileDescriptor::File(copy)) =
            (&entry.descriptor, &duplicate.descriptor)
        else {
            unreachable!("both slots hold the file");
        };
        copy.try_lock_position()
            .expect("the position lock is free")
            .set(5);
        assert_eq!(
            file.try_lock_position()
                .expect("the position lock is free")
                .get(),
            5
        );
        assert!(file.same_description(copy));
    }

    #[test]
    fn duplicate_shares_status_flags_but_not_close_on_exec() {
        let entry = FileDescriptorEntry::<Infallible, NoNetwork, u64>::new(
            FileDescriptor::NullDevice,
            false,
        );
        let mut duplicate = entry.clone();
        duplicate.set_fdflags(8);
        duplicate.close_on_exec = true;
        assert_eq!(entry.fdflags(), 8);
        assert!(!entry.close_on_exec);
    }

    #[test]
    fn duplicate_shares_socket_description() {
        use crate::{Socket, SocketFamily, SocketTime};

        let entry = FileDescriptorEntry::<Infallible, NoNetwork, u64>::new(
            FileDescriptor::Socket(Socket::tcp(SocketFamily::Ipv4)),
            false,
        );
        let duplicate = entry.clone();
        let (FileDescriptor::Socket(sock), FileDescriptor::Socket(dup_sock)) =
            (&entry.descriptor, &duplicate.descriptor)
        else {
            unreachable!("both slots hold the socket");
        };
        dup_sock.set_time(SocketTime::ReceiveTimeout, Some(42));
        assert_eq!(sock.options().time(SocketTime::ReceiveTimeout), Some(42));
        assert!(sock.same_description(dup_sock));
    }
}
