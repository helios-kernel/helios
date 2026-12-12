//! Linux `inotify(7)` system calls: `inotify_init`, `inotify_init1`,
//! `inotify_add_watch`, and `inotify_rm_watch`
//! (`fs/notify/inotify/inotify_user.c`, `include/uapi/linux/inotify.h`).

use super::fs::{Filesystem, fs_errno, read_user_path};
use super::*;
use helios_unix::{FDFLAG_NONBLOCK, FileDescriptor};

const ENOENT: u64 = 2;

// Linux UAPI `include/uapi/linux/inotify.h`: `inotify_init1` flags.
pub const IN_CLOEXEC: u32 = 0x0008_0000;
pub const IN_NONBLOCK: u32 = 0x0000_0800;

// Linux UAPI `include/uapi/linux/inotify.h`: subscribable events.
pub const IN_ACCESS: u32 = 0x0000_0001;
pub const IN_MODIFY: u32 = 0x0000_0002;
pub const IN_ATTRIB: u32 = 0x0000_0004;
pub const IN_CLOSE_WRITE: u32 = 0x0000_0008;
pub const IN_CLOSE_NOWRITE: u32 = 0x0000_0010;
pub const IN_OPEN: u32 = 0x0000_0020;
pub const IN_MOVED_FROM: u32 = 0x0000_0040;
pub const IN_MOVED_TO: u32 = 0x0000_0080;
pub const IN_CREATE: u32 = 0x0000_0100;
pub const IN_DELETE: u32 = 0x0000_0200;
pub const IN_DELETE_SELF: u32 = 0x0000_0400;
pub const IN_MOVE_SELF: u32 = 0x0000_0800;

pub const IN_CLOSE: u32 = IN_CLOSE_WRITE | IN_CLOSE_NOWRITE;
pub const IN_MOVE: u32 = IN_MOVED_FROM | IN_MOVED_TO;
pub const IN_ALL_EVENTS: u32 = IN_ACCESS
    | IN_MODIFY
    | IN_ATTRIB
    | IN_CLOSE_WRITE
    | IN_CLOSE_NOWRITE
    | IN_OPEN
    | IN_MOVED_FROM
    | IN_MOVED_TO
    | IN_CREATE
    | IN_DELETE
    | IN_DELETE_SELF
    | IN_MOVE_SELF;

// Kernel-generated output event bits.
pub const IN_UNMOUNT: u32 = 0x0000_2000;
pub const IN_Q_OVERFLOW: u32 = 0x0000_4000;
pub const IN_IGNORED: u32 = 0x0000_8000;
pub const IN_ISDIR: u32 = 0x4000_0000;

// Watch registration option flags.
pub const IN_ONLYDIR: u32 = 0x0100_0000;
pub const IN_DONT_FOLLOW: u32 = 0x0200_0000;
pub const IN_EXCL_UNLINK: u32 = 0x0400_0000;
pub const IN_MASK_CREATE: u32 = 0x1000_0000;
pub const IN_MASK_ADD: u32 = 0x2000_0000;
pub const IN_ONESHOT: u32 = 0x8000_0000;

/// Valid mask bits recognized by Linux `inotify_add_watch`
/// (`ALL_INOTIFY_BITS` in `include/linux/inotify.h`).
pub const ALL_INOTIFY_BITS: u32 = IN_ALL_EVENTS
    | IN_UNMOUNT
    | IN_Q_OVERFLOW
    | IN_IGNORED
    | IN_ONLYDIR
    | IN_DONT_FOLLOW
    | IN_EXCL_UNLINK
    | IN_MASK_CREATE
    | IN_MASK_ADD
    | IN_ISDIR
    | IN_ONESHOT;

/// `inotify_init()` (x86-64: 253) and `inotify_init1(flags)` (x86-64: 294, aarch64: 26).
pub(super) fn init<R: Resources, F: Filesystem<R>>(
    process: &Process<R>,
    args: [u64; 6],
    has_flags: bool,
    fs: &mut F,
) -> u64 {
    let flags = if has_flags { args[0] as u32 } else { 0 };
    if flags & !(IN_CLOEXEC | IN_NONBLOCK) != 0 {
        return errno(EINVAL);
    }
    let watcher = match fs.inotify_init() {
        Ok(watcher) => watcher,
        Err(error) => return fs_errno(error),
    };
    let entry = Entry::<R>::new(FileDescriptor::Inotify(watcher), flags & IN_CLOEXEC != 0);
    if flags & IN_NONBLOCK != 0 {
        entry.set_fdflags(FDFLAG_NONBLOCK);
    }
    process
        .shared
        .descriptors
        .lock()
        .insert_entry(entry)
        .map_or_else(io::descriptor_errno, u64::from)
}

/// `inotify_add_watch(fd, pathname, mask)` (x86-64: 254, aarch64: 27).
pub(super) async fn add_watch<R: Resources, M: UserMemory, F: Filesystem<R>>(
    process: &Process<R>,
    args: [u64; 6],
    memory: &M,
    fs: &mut F,
) -> u64 {
    let fd = args[0] as u32 as i32;
    let path_ptr = args[1];
    let mask = args[2] as u32;

    let watcher = {
        let table = process.shared.descriptors.lock();
        let Some(entry) = table.get_entry(fd) else {
            return errno(EBADF);
        };
        let FileDescriptor::Inotify(watcher) = &entry.descriptor else {
            return errno(EINVAL);
        };
        watcher.clone()
    };

    if (mask & IN_MASK_ADD != 0 && mask & IN_MASK_CREATE != 0) || (mask & ALL_INOTIFY_BITS == 0) {
        return errno(EINVAL);
    }

    let pathname = match read_user_path(memory, path_ptr).await {
        Ok(path) => path,
        Err(err) => return err,
    };
    if pathname.is_empty() {
        return errno(ENOENT);
    }

    let cwd = process.shared.cwd.lock().clone();
    let creds = process.credentials.lock().clone();
    match fs
        .inotify_add_watch(&watcher, &cwd, &pathname, mask, &creds)
        .await
    {
        Ok(wd) => wd as u64,
        Err(error) => fs_errno(error),
    }
}

/// `inotify_rm_watch(fd, wd)` (x86-64: 255, aarch64: 28).
pub(super) fn rm_watch<R: Resources, F: Filesystem<R>>(
    process: &Process<R>,
    args: [u64; 6],
    fs: &mut F,
) -> u64 {
    let fd = args[0] as u32 as i32;
    let wd = args[1] as u32 as i32;

    let watcher = {
        let table = process.shared.descriptors.lock();
        let Some(entry) = table.get_entry(fd) else {
            return errno(EBADF);
        };
        let FileDescriptor::Inotify(watcher) = &entry.descriptor else {
            return errno(EINVAL);
        };
        watcher.clone()
    };

    match fs.inotify_rm_watch(&watcher, wd) {
        Ok(()) => 0,
        Err(error) => fs_errno(error),
    }
}
