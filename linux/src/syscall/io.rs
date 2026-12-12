use super::signal::{ThreadSignalSlot, WaitOutcome};
use super::*;
use crate::signal_frame::{SIGINFO_SIZE, SigInfo};
use alloc::vec::Vec;
use core::future::{Future, poll_fn};
use core::task::Poll;
use helios_sync::{TryRead, TryWrite, byte_channel};
use helios_unix::{
    DescriptorTableError, Epoll, EventError, EventFd, FDFLAG_NONBLOCK, FDFLAG_PATH, FifoTryRead,
    FifoTryWrite, InotifyReadError, InotifyWatcher, Interest, InterestError, PseudoDeviceKind,
    PtyError, PtyTryRead, ReadinessEpoch, ReadinessSample, Signal, SignalSet,
};

const ENOSPC: u64 = 28;

/// Monotonic time and async deadline waits supplied by the execution owner.
pub trait Clock {
    fn now_nanos(&self) -> u64;
    fn sleep_until(&self, deadline: u64) -> impl Future<Output = ()> + Send;
}
// Linux UAPI: O_NONBLOCK, O_CLOEXEC and eventfd's semaphore bit.
const O_NONBLOCK_LINUX: u64 = 0x800;
const CLOEXEC: u64 = 0x80000;
const EAGAIN: u64 = 11;
const EPIPE: u64 = 32;
const EEXIST: u64 = 17;
const ENOENT: u64 = 2;
const EPOLLIN: u32 = poll::POLLIN;
const EPOLLOUT: u32 = poll::POLLOUT;
const EPOLLERR: u32 = poll::POLLERR;
const EPOLLHUP: u32 = poll::POLLHUP;
const EPOLLRDNORM: u32 = poll::POLLRDNORM;
const EPOLLWRNORM: u32 = poll::POLLWRNORM;
const EPOLLRDHUP: u32 = 0x2000;
const EPOLLONESHOT: u32 = 1 << 30; // Linux eventpoll.h
const EPOLLET: u32 = 1 << 31; // Linux eventpoll.h

pub(super) fn descriptor_errno(error: DescriptorTableError) -> u64 {
    errno(match error {
        DescriptorTableError::BadDescriptor(_) => EBADF,
        DescriptorTableError::TooManyDescriptors { .. } => 24, // EMFILE
        DescriptorTableError::IndexOverflow => 75,             // EOVERFLOW
    })
}
fn insert<R: Resources>(table: &mut Descriptors<R>, descriptor: Descriptor<R>, flags: u64) -> u64 {
    let entry = Entry::<R>::new(descriptor, flags & CLOEXEC != 0);
    if flags & O_NONBLOCK_LINUX != 0 {
        entry.set_fdflags(FDFLAG_NONBLOCK);
    }
    table
        .insert_entry(entry)
        .map_or_else(descriptor_errno, u64::from)
}
pub(super) fn event<R: Resources>(
    table: &mut Descriptors<R>,
    args: [u64; 6],
    has_flags: bool,
) -> u64 {
    let flags = if has_flags { args[1] as u32 as u64 } else { 0 };
    if flags & !(CLOEXEC | O_NONBLOCK_LINUX | 1) != 0 {
        return errno(EINVAL);
    }
    insert::<R>(
        table,
        FileDescriptor::Event(EventFd::new(args[0] as u32 as u64, flags & 1 != 0)),
        flags,
    )
}
pub(super) async fn pipe<R: Resources, M: UserMemory>(
    descriptors: &spin::Mutex<Descriptors<R>>,
    args: [u64; 6],
    memory: &mut M,
    has_flags: bool,
    uid: u32,
    gid: u32,
) -> u64 {
    let flags = if has_flags { args[1] as u32 as u64 } else { 0 };
    if flags & !(CLOEXEC | O_NONBLOCK_LINUX) != 0 {
        return errno(EINVAL);
    }
    let (writer, reader) = byte_channel();
    let inode = helios_unix::PipeInode::new(uid, gid);
    let (read, write) = {
        let mut table = descriptors.lock();
        let read = insert::<R>(
            &mut table,
            FileDescriptor::PipeRead {
                reader,
                inode: inode.clone(),
            },
            flags,
        );
        if read > i32::MAX as u64 {
            return read;
        }
        let write = insert::<R>(
            &mut table,
            FileDescriptor::PipeWrite { writer, inode },
            flags,
        );
        if write > i32::MAX as u64 {
            let _ = table.close(read as i32);
            return write;
        }
        (read, write)
    };
    let mut fds = [0; 8];
    fds[..4].copy_from_slice(&(read as u32).to_le_bytes());
    fds[4..].copy_from_slice(&(write as u32).to_le_bytes());
    if memory.write(args[0], &fds).await.is_err() {
        let mut table = descriptors.lock();
        let _ = table.close(read as i32);
        let _ = table.close(write as i32);
        return errno(EFAULT);
    }
    0
}
pub(super) fn duplicate<R: Resources, F: fs::Filesystem<R>>(
    abi: Abi,
    table: &mut Descriptors<R>,
    operation: Operation,
    arguments: [u64; 6],
    fs: &F,
) -> u64 {
    let [fd, arg, flags, ..] = arguments;
    let Some(mut entry) = table.get_entry(fd as u32 as i32).cloned() else {
        return errno(EBADF);
    };
    if operation == Operation::Fcntl {
        return match arg as u32 {
            // F_DUPFD (0) and F_DUPFD_CLOEXEC (1030)
            cmd @ (0 | 1030) => {
                let min_fd = flags as i32;
                if min_fd < 0 || (min_fd as usize) >= table.limit.get() {
                    return errno(EINVAL);
                }
                entry.close_on_exec = cmd == 1030;
                table
                    .insert_entry_from(min_fd, entry)
                    .map_or_else(descriptor_errno, u64::from)
            }
            // F_GETFD
            1 => u64::from(entry.close_on_exec),
            // F_SETFD
            2 => {
                table.get_entry_mut(fd as u32 as i32).unwrap().close_on_exec = flags & 1 != 0;
                0
            }
            // F_GETFL: access mode belongs to the open resource; status flags
            // live on the shared open file description.
            3 => {
                let mut fdflags = entry.fdflags();
                let mode = match &entry.descriptor {
                    FileDescriptor::File(open) => fs.file_access(open.node()).linux_accmode(),
                    FileDescriptor::Preopen { descriptor, .. } => {
                        fs.file_access(descriptor).linux_accmode()
                    }
                    FileDescriptor::PipeRead { .. }
                    | FileDescriptor::FifoRead(_)
                    | FileDescriptor::Inotify(_)
                    | FileDescriptor::Stdin { .. } => fs::O_RDONLY,
                    FileDescriptor::PipeWrite { .. }
                    | FileDescriptor::FifoWrite(_)
                    | FileDescriptor::Stdout
                    | FileDescriptor::Stderr => fs::O_WRONLY,
                    FileDescriptor::PseudoDevice(dev) => match (dev.readable, dev.writable) {
                        (true, true) => fs::O_RDWR,
                        (true, false) => fs::O_RDONLY,
                        (false, true) => fs::O_WRONLY,
                        (false, false) => fs::O_RDONLY,
                    },
                    FileDescriptor::Socket(sock) => {
                        if sock.is_nonblocking() {
                            fdflags |= FDFLAG_NONBLOCK;
                        }
                        fs::O_RDWR
                    }
                    _ => fs::O_RDWR,
                };
                mode | fs::fdflags_to_linux(abi, fdflags)
            }
            // F_SETFL
            4 => {
                if entry.fdflags() & FDFLAG_PATH != 0 {
                    return errno(EBADF);
                }
                let updated = fs::apply_setfl(abi, entry.fdflags(), flags);
                let slot = table.get_entry(fd as u32 as i32).unwrap();
                slot.set_fdflags(updated);
                if let FileDescriptor::Socket(sock) = &slot.descriptor {
                    sock.set_nonblocking(updated & FDFLAG_NONBLOCK != 0);
                }
                0
            }
            _ => errno(EINVAL),
        };
    }
    entry.close_on_exec = false;
    match operation {
        Operation::Dup => table
            .insert_entry(entry)
            .map_or_else(descriptor_errno, u64::from),
        Operation::Dup2 | Operation::Dup3 => {
            if operation == Operation::Dup3 {
                if flags & !CLOEXEC != 0 || fd as u32 == arg as u32 {
                    return errno(EINVAL);
                }
                entry.close_on_exec = flags & CLOEXEC != 0;
            } else if fd as u32 == arg as u32 {
                return fd as u32 as u64;
            }
            table
                .insert_entry_at(arg as u32 as i32, entry)
                .map_or_else(descriptor_errno, u64::from)
        }
        _ => unreachable!("only duplication syscalls reach this dispatcher"),
    }
}
pub(super) async fn write_resource<R: Resources, M: UserMemory, O: Stdio + System>(
    process: &Process<R>,
    entry: &Entry<R>,
    args: [u64; 6],
    memory: &M,
    io: &mut O,
) -> SyscallOutcome {
    let signals = &process.signals;
    match &entry.descriptor {
        FileDescriptor::Event(event) => {
            if args[2] < 8 {
                return SyscallOutcome::Return(errno(EINVAL));
            }
            let mut bytes = [0; 8];
            if memory.read(args[1], &mut bytes).await.is_err() {
                return SyscallOutcome::Return(errno(EFAULT));
            }
            let value = u64::from_le_bytes(bytes);
            loop {
                let mut wait = event.wait_state();
                match event.write(value) {
                    Ok(()) => return SyscallOutcome::Return(8),
                    Err(EventError::InvalidIncrement) => {
                        return SyscallOutcome::Return(errno(EINVAL));
                    }
                    Err(EventError::WouldBlock) if entry.fdflags() & FDFLAG_NONBLOCK != 0 => {
                        return SyscallOutcome::Return(errno(EAGAIN));
                    }
                    Err(EventError::WouldBlock) => {
                        if matches!(
                            signals
                                .interruptible(poll_fn(|cx| event.poll_changed(cx, &mut wait)))
                                .await,
                            WaitOutcome::Interrupted
                        ) {
                            return SyscallOutcome::RestartSys;
                        }
                    }
                }
            }
        }
        FileDescriptor::Timer(_)
        | FileDescriptor::Signal(_)
        | FileDescriptor::PidFd(_)
        | FileDescriptor::NsFd(_) => SyscallOutcome::Return(errno(EINVAL)),
        FileDescriptor::PipeWrite { writer, .. } => {
            let mut total = 0;
            let mut bytes = [0; 4096];
            while total < args[2].min(MAX_RW_COUNT) {
                let size = (args[2].min(MAX_RW_COUNT) - total).min(bytes.len() as u64) as usize;
                if memory
                    .read(args[1].wrapping_add(total), &mut bytes[..size])
                    .await
                    .is_err()
                {
                    return SyscallOutcome::Return(if total == 0 { errno(EFAULT) } else { total });
                }
                let chunk = Bytes::copy_from_slice(&bytes[..size]);
                let result = if entry.fdflags() & FDFLAG_NONBLOCK != 0 {
                    match writer.try_write(chunk) {
                        TryWrite::Written => Ok(()),
                        TryWrite::Closed => Err(Some(EPIPE)),
                        TryWrite::Full(_) => Err(Some(EAGAIN)),
                    }
                } else {
                    match signals.interruptible(writer.write(chunk)).await {
                        WaitOutcome::Ready(Ok(())) => Ok(()),
                        WaitOutcome::Ready(Err(_)) => Err(Some(EPIPE)),
                        WaitOutcome::Interrupted => Err(None),
                    }
                };
                match result {
                    Ok(()) => total += size as u64,
                    Err(Some(EPIPE)) => {
                        // Linux `fs/pipe.c` `pipe_write`: broken pipe raises
                        // `SIGPIPE` on the writing thread and returns `-EPIPE`.
                        signals
                            .process()
                            .raise_thread(signals, SigInfo::from_kernel(Signal::SIGPIPE));
                        return SyscallOutcome::Return(if total == 0 {
                            errno(EPIPE)
                        } else {
                            total
                        });
                    }
                    Err(Some(error)) => {
                        return SyscallOutcome::Return(if total == 0 {
                            errno(error)
                        } else {
                            total
                        });
                    }
                    Err(None) => {
                        return if total == 0 {
                            SyscallOutcome::RestartSys
                        } else {
                            SyscallOutcome::Return(total)
                        };
                    }
                }
            }
            SyscallOutcome::Return(total)
        }
        FileDescriptor::FifoWrite(writer) => {
            write_fifo_common(
                signals,
                entry.fdflags(),
                args,
                memory,
                FifoWriteEnd::Write(writer),
            )
            .await
        }
        FileDescriptor::FifoReadWrite(rw) => {
            write_fifo_common(
                signals,
                entry.fdflags(),
                args,
                memory,
                FifoWriteEnd::ReadWrite(rw),
            )
            .await
        }
        FileDescriptor::PtyMaster(master) => {
            let count = args[2].min(MAX_RW_COUNT);
            let mut total = 0u64;
            let mut bytes = [0u8; 4096];
            while total < count {
                let size = (count - total).min(bytes.len() as u64) as usize;
                if memory
                    .read(args[1].wrapping_add(total), &mut bytes[..size])
                    .await
                    .is_err()
                {
                    return SyscallOutcome::Return(if total == 0 { errno(EFAULT) } else { total });
                }
                let (written, pending_sig) = master.write(&bytes[..size]);
                if let Some((pgid, sig)) = pending_sig {
                    let caller_user_ns = process.user_ns();
                    let _ = super::signal::kill(
                        &process.shared.pids,
                        &caller_user_ns,
                        process.pid(),
                        process.shared.signals.pgid(),
                        &Credentials::root(),
                        [(-(pgid as i64)) as u64, u64::from(sig.raw()), 0, 0, 0, 0],
                    );
                }
                total += written as u64;
            }
            SyscallOutcome::Return(total)
        }
        FileDescriptor::PtySlave(slave) => {
            let count = args[2].min(MAX_RW_COUNT);
            let mut total = 0u64;
            let mut bytes = [0u8; 4096];
            while total < count {
                let size = (count - total).min(bytes.len() as u64) as usize;
                if memory
                    .read(args[1].wrapping_add(total), &mut bytes[..size])
                    .await
                    .is_err()
                {
                    return SyscallOutcome::Return(if total == 0 { errno(EFAULT) } else { total });
                }
                match slave.write(&bytes[..size]) {
                    Ok(written) => total += written as u64,
                    Err(PtyError::Closed | PtyError::Locked) => {
                        return SyscallOutcome::Return(if total == 0 { errno(EIO) } else { total });
                    }
                    Err(PtyError::WouldBlock) => {
                        return SyscallOutcome::Return(if total == 0 {
                            errno(EAGAIN)
                        } else {
                            total
                        });
                    }
                }
            }
            SyscallOutcome::Return(total)
        }
        FileDescriptor::NullDevice => SyscallOutcome::Return(args[2].min(MAX_RW_COUNT)),
        FileDescriptor::PseudoDevice(dev) => {
            if !dev.writable {
                return SyscallOutcome::Return(errno(EBADF));
            }
            match dev.kind {
                PseudoDeviceKind::Null
                | PseudoDeviceKind::Zero
                | PseudoDeviceKind::Random
                | PseudoDeviceKind::Urandom => SyscallOutcome::Return(args[2].min(MAX_RW_COUNT)),
                PseudoDeviceKind::Full => SyscallOutcome::Return(errno(ENOSPC)),
                PseudoDeviceKind::Tty | PseudoDeviceKind::Console => {
                    let nonblock = entry.fdflags() & FDFLAG_NONBLOCK != 0;
                    let count = args[2].min(MAX_RW_COUNT);
                    if args[1].checked_add(count).is_none() {
                        return SyscallOutcome::Return(errno(EFAULT));
                    }
                    let mut buffer = [0u8; 4096];
                    let mut written = 0u64;
                    while written < count {
                        let addr = args[1] + written;
                        let page_rem = buffer.len() - (addr as usize & (buffer.len() - 1));
                        let size = (count - written).min(page_rem as u64) as usize;
                        if memory.read(addr, &mut buffer[..size]).await.is_err() {
                            return SyscallOutcome::Return(if written == 0 {
                                errno(EFAULT)
                            } else {
                                written
                            });
                        }
                        let step = if nonblock {
                            io.try_write(Stream::Stdout, &buffer[..size])
                        } else {
                            io.write(Stream::Stdout, &buffer[..size]).await
                        };
                        match step {
                            Ok(n) => {
                                written += n as u64;
                                if n < size {
                                    break;
                                }
                            }
                            Err(error) => {
                                return SyscallOutcome::Return(if written != 0 {
                                    written
                                } else {
                                    errno(match error {
                                        WriteError::Interrupted => EINTR,
                                        WriteError::Io => EIO,
                                        WriteError::Denied => EACCES,
                                        WriteError::WouldBlock => EAGAIN,
                                    })
                                });
                            }
                        }
                    }
                    SyscallOutcome::Return(written)
                }
            }
        }
        _ => SyscallOutcome::Return(errno(EBADF)),
    }
}

enum FifoWriteEnd<'a> {
    Write(&'a helios_unix::FifoWriter),
    ReadWrite(&'a helios_unix::FifoReadWrite),
}

async fn write_fifo_common<M: UserMemory>(
    signals: &ThreadSignalSlot,
    fdflags: u16,
    args: [u64; 6],
    memory: &M,
    target: FifoWriteEnd<'_>,
) -> SyscallOutcome {
    let nonblock = fdflags & FDFLAG_NONBLOCK != 0;
    let count = args[2].min(MAX_RW_COUNT);
    let mut total = 0u64;
    let mut bytes = [0u8; 4096];
    while total < count {
        let size = (count - total).min(bytes.len() as u64) as usize;
        if memory
            .read(args[1].wrapping_add(total), &mut bytes[..size])
            .await
            .is_err()
        {
            return SyscallOutcome::Return(if total == 0 { errno(EFAULT) } else { total });
        }
        let mut offset = 0usize;
        while offset < size {
            let chunk = &bytes[offset..size];
            let step = match target {
                FifoWriteEnd::Write(writer) => {
                    if nonblock {
                        match writer.try_write(chunk) {
                            FifoTryWrite::Written(n) => Ok(n),
                            FifoTryWrite::WouldBlock => Err(Some(EAGAIN)),
                            FifoTryWrite::BrokenPipe => Err(Some(EPIPE)),
                        }
                    } else {
                        match signals.interruptible(writer.write(chunk)).await {
                            WaitOutcome::Ready(Ok(n)) => Ok(n),
                            WaitOutcome::Ready(Err(_)) => Err(Some(EPIPE)),
                            WaitOutcome::Interrupted => Err(None),
                        }
                    }
                }
                FifoWriteEnd::ReadWrite(rw) => {
                    if nonblock {
                        match rw.try_write(chunk) {
                            FifoTryWrite::Written(n) => Ok(n),
                            FifoTryWrite::WouldBlock => Err(Some(EAGAIN)),
                            FifoTryWrite::BrokenPipe => Err(Some(EPIPE)),
                        }
                    } else {
                        match signals.interruptible(rw.write(chunk)).await {
                            WaitOutcome::Ready(Ok(n)) => Ok(n),
                            WaitOutcome::Ready(Err(_)) => Err(Some(EPIPE)),
                            WaitOutcome::Interrupted => Err(None),
                        }
                    }
                }
            };
            match step {
                Ok(n) => {
                    offset += n;
                    total += n as u64;
                    if n == 0 {
                        return SyscallOutcome::Return(total);
                    }
                }
                Err(Some(EPIPE)) => {
                    signals
                        .process()
                        .raise_thread(signals, SigInfo::from_kernel(Signal::SIGPIPE));
                    return SyscallOutcome::Return(if total == 0 { errno(EPIPE) } else { total });
                }
                Err(Some(error)) => {
                    return SyscallOutcome::Return(if total == 0 { errno(error) } else { total });
                }
                Err(None) => {
                    return if total == 0 {
                        SyscallOutcome::RestartSys
                    } else {
                        SyscallOutcome::Return(total)
                    };
                }
            }
        }
    }
    SyscallOutcome::Return(total)
}

pub(super) async fn read_resource<R: Resources, M: UserMemory, O: Stdio + Clock + System>(
    process: &Process<R>,
    entry: &Entry<R>,
    args: [u64; 6],
    memory: &mut M,
    io: &mut O,
) -> SyscallOutcome {
    let signals = &process.signals;
    let nonblock = entry.fdflags() & FDFLAG_NONBLOCK != 0;
    match &entry.descriptor {
        FileDescriptor::Event(event) => {
            if args[2] < 8 {
                return SyscallOutcome::Return(errno(EINVAL));
            }
            // Validate the destination before consuming the counter.
            if memory.check_writable(args[1], 8).await.is_err() {
                return SyscallOutcome::Return(errno(EFAULT));
            }
            let value = if nonblock {
                match event.try_read() {
                    Ok(value) => value,
                    Err(_) => return SyscallOutcome::Return(errno(EAGAIN)),
                }
            } else {
                match signals.interruptible(event.read()).await {
                    WaitOutcome::Ready(value) => value,
                    WaitOutcome::Interrupted => return SyscallOutcome::RestartSys,
                }
            };
            if memory.write(args[1], &value.to_le_bytes()).await.is_err() {
                return SyscallOutcome::Return(errno(EFAULT));
            }
            SyscallOutcome::Return(8)
        }
        FileDescriptor::Timer(timer) => {
            if args[2] < 8 {
                return SyscallOutcome::Return(errno(EINVAL));
            }
            // Validate the destination before consuming expirations.
            if memory.check_writable(args[1], 8).await.is_err() {
                return SyscallOutcome::Return(errno(EFAULT));
            }
            let ticks = loop {
                let mut wait = timer.wait_state();
                let now_mono = io.now_nanos();
                let now_real = io.realtime_nanos();
                if let Some(count) = timer.try_read(now_mono, now_real) {
                    break count;
                }
                if nonblock {
                    return SyscallOutcome::Return(errno(EAGAIN));
                }
                let deadline = timer.next_monotonic_deadline(now_mono, now_real);
                let sleep = async {
                    match deadline {
                        Some(end) => io.sleep_until(end).await,
                        None => core::future::pending().await,
                    }
                };
                let mut sleep = core::pin::pin!(sleep);
                let wake = poll_fn(|cx| {
                    if sleep.as_mut().poll(cx).is_ready()
                        || timer.poll_changed(cx, &mut wait).is_ready()
                    {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                });
                if matches!(signals.interruptible(wake).await, WaitOutcome::Interrupted) {
                    return SyscallOutcome::RestartSys;
                }
            };
            if memory.write(args[1], &ticks.to_le_bytes()).await.is_err() {
                return SyscallOutcome::Return(errno(EFAULT));
            }
            SyscallOutcome::Return(8)
        }
        FileDescriptor::Signal(sfd) => {
            let max_records = args[2] / SIGINFO_SIZE as u64;
            if max_records == 0 {
                return SyscallOutcome::Return(errno(EINVAL));
            }
            // Validate the first record buffer before dequeuing any signal.
            if memory.check_writable(args[1], SIGINFO_SIZE).await.is_err() {
                return SyscallOutcome::Return(errno(EFAULT));
            }
            let first = loop {
                let mut sfd_wait = sfd.wait_state();
                let mut sig_wait = process.shared.signals.signalfd_waiter();
                if let Some(info) = signals.try_dequeue_for_signalfd(sfd.mask()) {
                    break info;
                }
                if nonblock {
                    return SyscallOutcome::Return(errno(EAGAIN));
                }
                let wake = poll_fn(|cx| {
                    if sfd.poll_changed(cx, &mut sfd_wait).is_ready()
                        || process
                            .shared
                            .signals
                            .poll_signalfd_changed(cx, &mut sig_wait)
                            .is_ready()
                    {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                });
                if matches!(signals.interruptible(wake).await, WaitOutcome::Interrupted) {
                    return SyscallOutcome::RestartSys;
                }
            };
            let encoded = first.encode_signalfd();
            if memory.write(args[1], &encoded).await.is_err() {
                return SyscallOutcome::Return(errno(EFAULT));
            }
            let mut total = SIGINFO_SIZE as u64;
            for _ in 1..max_records {
                let Some(next) = signals.try_dequeue_for_signalfd(sfd.mask()) else {
                    break;
                };
                let encoded = next.encode_signalfd();
                if memory
                    .write(args[1].wrapping_add(total), &encoded)
                    .await
                    .is_err()
                {
                    break;
                }
                total += SIGINFO_SIZE as u64;
            }
            SyscallOutcome::Return(total)
        }
        FileDescriptor::PidFd(_) | FileDescriptor::NsFd(_) => SyscallOutcome::Return(errno(EINVAL)),
        FileDescriptor::Inotify(watch) => {
            let count = args[2].min(MAX_RW_COUNT) as usize;
            if count == 0 {
                return SyscallOutcome::Return(0);
            }
            let notify = watch.notify();
            let buf_len = loop {
                let mut wait = watch.wait_state();
                if let Some(first_len) = watch.next_event_len() {
                    if count < first_len {
                        return SyscallOutcome::Return(errno(EINVAL));
                    }
                    let available = watch.readable_bytes().max(first_len);
                    break count.min(available).min(64 * 1024);
                }
                if nonblock {
                    return SyscallOutcome::Return(errno(EAGAIN));
                }
                if matches!(
                    signals
                        .interruptible(poll_fn(|cx| notify.poll_notified(cx, &mut wait)))
                        .await,
                    WaitOutcome::Interrupted
                ) {
                    return SyscallOutcome::RestartSys;
                }
            };
            // Validate user destination writability before consuming queued events.
            if memory.check_writable(args[1], buf_len).await.is_err() {
                return SyscallOutcome::Return(errno(EFAULT));
            }
            let mut scratch = alloc::vec![0u8; buf_len];
            let written = match watch.try_read_events(&mut scratch) {
                Ok(n) => n,
                Err(InotifyReadError::BufferTooSmall) => {
                    return SyscallOutcome::Return(errno(EINVAL));
                }
                Err(InotifyReadError::WouldBlock) => {
                    return SyscallOutcome::Return(errno(EAGAIN));
                }
            };
            if memory.write(args[1], &scratch[..written]).await.is_err() {
                return SyscallOutcome::Return(errno(EFAULT));
            }
            SyscallOutcome::Return(written as u64)
        }
        FileDescriptor::PipeRead { reader, .. } => {
            let limit = args[2].min(MAX_RW_COUNT) as usize;
            if memory.check_writable(args[1], limit).await.is_err() {
                return SyscallOutcome::Return(errno(EFAULT));
            }
            let next = if nonblock {
                match reader.try_read_limit(limit) {
                    TryRead::Ready(bytes) => Some(bytes),
                    TryRead::Eof => None,
                    TryRead::Pending => return SyscallOutcome::Return(errno(EAGAIN)),
                }
            } else {
                match signals.interruptible(reader.read_limit(limit)).await {
                    WaitOutcome::Ready(bytes) => bytes,
                    WaitOutcome::Interrupted => return SyscallOutcome::RestartSys,
                }
            };
            let Some(bytes) = next else {
                return SyscallOutcome::Return(0);
            };
            if memory.write(args[1], &bytes).await.is_err() {
                return SyscallOutcome::Return(errno(EFAULT));
            }
            SyscallOutcome::Return(bytes.len() as u64)
        }
        FileDescriptor::FifoRead(reader) => {
            let limit = args[2].min(MAX_RW_COUNT) as usize;
            if limit == 0 {
                return SyscallOutcome::Return(0);
            }
            if memory.check_writable(args[1], limit).await.is_err() {
                return SyscallOutcome::Return(errno(EFAULT));
            }
            let bytes = if nonblock {
                match reader.try_read(limit) {
                    FifoTryRead::Ready(bytes) => bytes,
                    FifoTryRead::Eof => return SyscallOutcome::Return(0),
                    FifoTryRead::WouldBlock => return SyscallOutcome::Return(errno(EAGAIN)),
                }
            } else {
                match signals.interruptible(reader.read(limit)).await {
                    WaitOutcome::Ready(bytes) => bytes,
                    WaitOutcome::Interrupted => return SyscallOutcome::RestartSys,
                }
            };
            if !bytes.is_empty() && memory.write(args[1], &bytes).await.is_err() {
                return SyscallOutcome::Return(errno(EFAULT));
            }
            SyscallOutcome::Return(bytes.len() as u64)
        }
        FileDescriptor::FifoReadWrite(rw) => {
            let limit = args[2].min(MAX_RW_COUNT) as usize;
            if limit == 0 {
                return SyscallOutcome::Return(0);
            }
            if memory.check_writable(args[1], limit).await.is_err() {
                return SyscallOutcome::Return(errno(EFAULT));
            }
            let bytes = if nonblock {
                match rw.try_read(limit) {
                    FifoTryRead::Ready(bytes) => bytes,
                    FifoTryRead::Eof => return SyscallOutcome::Return(0),
                    FifoTryRead::WouldBlock => return SyscallOutcome::Return(errno(EAGAIN)),
                }
            } else {
                match signals.interruptible(rw.read(limit)).await {
                    WaitOutcome::Ready(bytes) => bytes,
                    WaitOutcome::Interrupted => return SyscallOutcome::RestartSys,
                }
            };
            if !bytes.is_empty() && memory.write(args[1], &bytes).await.is_err() {
                return SyscallOutcome::Return(errno(EFAULT));
            }
            SyscallOutcome::Return(bytes.len() as u64)
        }
        FileDescriptor::PtyMaster(master) => {
            let limit = args[2].min(MAX_RW_COUNT) as usize;
            if limit == 0 {
                return SyscallOutcome::Return(0);
            }
            if memory.check_writable(args[1], limit).await.is_err() {
                return SyscallOutcome::Return(errno(EFAULT));
            }
            let bytes = if nonblock {
                match master.try_read(limit) {
                    PtyTryRead::Ready(bytes) => bytes,
                    PtyTryRead::Eof => return SyscallOutcome::Return(0),
                    PtyTryRead::Closed => return SyscallOutcome::Return(errno(EIO)),
                    PtyTryRead::WouldBlock => return SyscallOutcome::Return(errno(EAGAIN)),
                }
            } else {
                match signals.interruptible(master.read(limit)).await {
                    WaitOutcome::Ready(Ok(bytes)) => bytes,
                    WaitOutcome::Ready(Err(PtyError::Closed | PtyError::Locked)) => {
                        return SyscallOutcome::Return(errno(EIO));
                    }
                    WaitOutcome::Ready(Err(PtyError::WouldBlock)) => {
                        return SyscallOutcome::Return(errno(EAGAIN));
                    }
                    WaitOutcome::Interrupted => return SyscallOutcome::RestartSys,
                }
            };
            if !bytes.is_empty() && memory.write(args[1], &bytes).await.is_err() {
                return SyscallOutcome::Return(errno(EFAULT));
            }
            SyscallOutcome::Return(bytes.len() as u64)
        }
        FileDescriptor::PtySlave(slave) => {
            let limit = args[2].min(MAX_RW_COUNT) as usize;
            if limit == 0 {
                return SyscallOutcome::Return(0);
            }
            if memory.check_writable(args[1], limit).await.is_err() {
                return SyscallOutcome::Return(errno(EFAULT));
            }
            let bytes = if nonblock {
                match slave.try_read(limit) {
                    PtyTryRead::Ready(bytes) => bytes,
                    PtyTryRead::Eof | PtyTryRead::Closed => return SyscallOutcome::Return(0),
                    PtyTryRead::WouldBlock => return SyscallOutcome::Return(errno(EAGAIN)),
                }
            } else {
                match signals.interruptible(slave.read(limit)).await {
                    WaitOutcome::Ready(bytes) => bytes,
                    WaitOutcome::Interrupted => return SyscallOutcome::RestartSys,
                }
            };
            if !bytes.is_empty() && memory.write(args[1], &bytes).await.is_err() {
                return SyscallOutcome::Return(errno(EFAULT));
            }
            SyscallOutcome::Return(bytes.len() as u64)
        }
        FileDescriptor::NullDevice => SyscallOutcome::Return(0),
        FileDescriptor::PseudoDevice(dev) => {
            if !dev.readable {
                return SyscallOutcome::Return(errno(EBADF));
            }
            let count = args[2].min(MAX_RW_COUNT);
            match dev.kind {
                PseudoDeviceKind::Null => SyscallOutcome::Return(0),
                PseudoDeviceKind::Zero | PseudoDeviceKind::Full => {
                    let zeros = [0u8; 4096];
                    let mut done = 0u64;
                    while done < count {
                        let step = (count - done).min(zeros.len() as u64) as usize;
                        if memory
                            .write(args[1].wrapping_add(done), &zeros[..step])
                            .await
                            .is_err()
                        {
                            return SyscallOutcome::Return(if done == 0 {
                                errno(EFAULT)
                            } else {
                                done
                            });
                        }
                        done += step as u64;
                    }
                    SyscallOutcome::Return(done)
                }
                PseudoDeviceKind::Random | PseudoDeviceKind::Urandom => {
                    let mut buf = [0u8; 4096];
                    let mut done = 0u64;
                    while done < count {
                        let step = (count - done).min(buf.len() as u64) as usize;
                        io.fill_random(&mut buf[..step]);
                        if memory
                            .write(args[1].wrapping_add(done), &buf[..step])
                            .await
                            .is_err()
                        {
                            return SyscallOutcome::Return(if done == 0 {
                                errno(EFAULT)
                            } else {
                                done
                            });
                        }
                        done += step as u64;
                    }
                    SyscallOutcome::Return(done)
                }
                PseudoDeviceKind::Tty | PseudoDeviceKind::Console => {
                    let limit = count as usize;
                    if limit == 0 {
                        return SyscallOutcome::Return(0);
                    }
                    if memory.check_writable(args[1], limit).await.is_err() {
                        return SyscallOutcome::Return(errno(EFAULT));
                    }
                    let stdin_guard = match signals
                        .interruptible(process.shared.stdin_lock.lock())
                        .await
                    {
                        WaitOutcome::Ready(guard) => guard,
                        WaitOutcome::Interrupted => return SyscallOutcome::RestartSys,
                    };
                    if process.shared.stdin_carry.lock().is_empty() {
                        if nonblock {
                            match io.try_read_input(limit) {
                                StdinTryRead::Ready(bytes) => {
                                    *process.shared.stdin_carry.lock() = bytes;
                                }
                                StdinTryRead::Eof => return SyscallOutcome::Return(0),
                                StdinTryRead::WouldBlock => {
                                    return SyscallOutcome::Return(errno(EAGAIN));
                                }
                                StdinTryRead::Denied => {
                                    return SyscallOutcome::Return(errno(EACCES));
                                }
                            }
                        } else {
                            match signals.interruptible(io.read_input(limit)).await {
                                WaitOutcome::Ready(Ok(bytes)) => {
                                    *process.shared.stdin_carry.lock() = bytes;
                                }
                                WaitOutcome::Ready(Err(Denied)) => {
                                    return SyscallOutcome::Return(errno(EACCES));
                                }
                                WaitOutcome::Interrupted => return SyscallOutcome::RestartSys,
                            }
                        }
                    }
                    let bytes = {
                        let mut carry = process.shared.stdin_carry.lock();
                        let take = carry.len().min(limit);
                        carry.split_to(take)
                    };
                    drop(stdin_guard);
                    if memory.write(args[1], &bytes).await.is_err() {
                        return SyscallOutcome::Return(errno(EFAULT));
                    }
                    SyscallOutcome::Return(bytes.len() as u64)
                }
            }
        }
        _ => SyscallOutcome::Return(errno(EBADF)),
    }
}
pub(super) fn epoll_create<R: Resources>(
    table: &mut Descriptors<R>,
    args: [u64; 6],
    has_flags: bool,
) -> u64 {
    let flags = if has_flags {
        args[0] as u32 as u64
    } else {
        if (args[0] as i32) <= 0 {
            return errno(EINVAL);
        }
        0
    };
    if flags & !CLOEXEC != 0 {
        return errno(EINVAL);
    }
    insert::<R>(table, FileDescriptor::Epoll(Epoll::new()), flags)
}
pub(super) async fn epoll_ctl<R: Resources, M: UserMemory, D: Drm<R>>(
    abi: Abi,
    descriptors: &spin::Mutex<Descriptors<R>>,
    args: [u64; 6],
    memory: &M,
    drm: &D,
) -> u64 {
    let epfd = args[0] as u32 as i32;
    let op = args[1] as u32;
    let fd = args[2] as u32 as i32;
    let parsed_interest = if op == 2 {
        None
    } else {
        if op != 1 && op != 3 {
            return errno(EINVAL);
        }
        // Validate descriptor preconditions before reading user memory, then
        // release the descriptor lock while awaiting user memory access.
        {
            let table = descriptors.lock();
            let Some(entry) = table.get_entry(epfd) else {
                return errno(EBADF);
            };
            let FileDescriptor::Epoll(epoll) = &entry.descriptor else {
                return errno(EINVAL);
            };
            let Some(target) = table.get_entry(fd) else {
                return errno(EBADF);
            };
            if target.fdflags() & FDFLAG_PATH != 0 {
                return errno(EBADF);
            }
            if fd == epfd {
                return errno(EINVAL);
            }
            let file_refuses_epoll = match &target.descriptor {
                FileDescriptor::File(open) => drm.drm_poll_state(open.node()).is_none(),
                FileDescriptor::Preopen { .. } | FileDescriptor::NullDevice => true,
                FileDescriptor::PseudoDevice(dev) => dev.kind.refuses_epoll(),
                _ => false,
            };
            if file_refuses_epoll {
                return errno(EPERM);
            }
            if let FileDescriptor::Epoll(target) = &target.descriptor {
                if target.same_object(epoll) {
                    return errno(EINVAL);
                }
                if op == 1 && !valid_nesting::<R>(target, epoll, &table, 1) {
                    return errno(40); // ELOOP
                }
            }
        }
        let data = abi.epoll_data_offset();
        let mut event = [0; 16];
        let bytes = &mut event[..data + 8];
        if memory.read(args[3], bytes).await.is_err() {
            return errno(EFAULT);
        }
        let events = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        if events
            & !(EPOLLIN
                | EPOLLOUT
                | EPOLLERR
                | EPOLLHUP
                | EPOLLRDNORM
                | EPOLLWRNORM
                | EPOLLRDHUP
                | EPOLLONESHOT
                | EPOLLET)
            != 0
        {
            return errno(EINVAL);
        }
        Some((
            events & !(EPOLLONESHOT | EPOLLET),
            events & EPOLLONESHOT != 0,
            events & EPOLLET != 0,
            R::Data::from_linux(u64::from_le_bytes(bytes[data..].try_into().unwrap())),
        ))
    };

    let table = descriptors.lock();
    let Some(entry) = table.get_entry(epfd) else {
        return errno(EBADF);
    };
    let FileDescriptor::Epoll(epoll) = &entry.descriptor else {
        return errno(EINVAL);
    };
    let Some(target) = table.get_entry(fd) else {
        return errno(EBADF);
    };
    if target.fdflags() & FDFLAG_PATH != 0 {
        return errno(EBADF);
    }
    if fd == epfd {
        return errno(EINVAL);
    }
    // Regular files, directories, and `/dev/{null,zero,full}` cannot be
    // monitored by epoll (`EPERM`), whereas pipes, FIFOs, sockets, PTYs,
    // random devices, standard streams, and DRM `sync_file`/`dma-buf` fds can.
    if matches!(
        target.descriptor,
        FileDescriptor::Preopen { .. } | FileDescriptor::NullDevice
    ) || matches!(
        &target.descriptor,
        FileDescriptor::File(open) if drm.drm_poll_state(open.node()).is_none()
    ) || matches!(
        target.descriptor,
        FileDescriptor::PseudoDevice(dev) if dev.kind.refuses_epoll()
    ) {
        return errno(EPERM);
    }
    let description = target.open_description();
    if let FileDescriptor::Epoll(target) = &target.descriptor {
        if target.same_object(epoll) {
            return errno(EINVAL);
        }
        if op == 1 && !valid_nesting::<R>(target, epoll, &table, 1) {
            return errno(40);
        } // ELOOP
    }
    let result = if op == 2 {
        epoll.remove(fd, &description)
    } else {
        let (events, one_shot, edge_triggered, data) =
            parsed_interest.expect("interest decoded for EPOLL_CTL_ADD/MOD");
        let interest = Interest {
            fd,
            description: description.clone(),
            events,
            one_shot,
            edge_triggered,
            data,
        };
        if op == 1 {
            match epoll.add(interest) {
                Ok(()) => {
                    let valid = table.entries.iter().flatten().all(|entry| {
                        let FileDescriptor::Epoll(root) = &entry.descriptor else {
                            return true;
                        };
                        root.registrations().iter().all(|interest| {
                            match table
                                .resolve_description(interest.fd, &interest.description)
                                .map(|(_, entry)| &entry.descriptor)
                            {
                                Some(FileDescriptor::Epoll(child)) => {
                                    valid_nesting::<R>(child, root, &table, 1)
                                }
                                _ => true,
                            }
                        })
                    });
                    if !valid {
                        epoll
                            .remove(fd, &description)
                            .expect("new registration exists");
                        return errno(40); // ELOOP
                    }
                    Ok(())
                }
                error => error,
            }
        } else {
            epoll.modify(interest)
        }
    };
    match result {
        Ok(()) => 0,
        Err(InterestError::Exists) => errno(EEXIST),
        Err(InterestError::NotFound) => errno(ENOENT),
    }
}
// Linux limits nested epoll traversal to five levels (eventpoll.c EP_MAX_NESTS).
fn valid_nesting<R: Resources>(
    target: &Epoll<R::Data>,
    parent: &Epoll<R::Data>,
    table: &Descriptors<R>,
    depth: usize,
) -> bool {
    depth <= 4
        && !target.same_object(parent)
        && target.registrations().iter().all(|interest| {
            match table
                .resolve_description(interest.fd, &interest.description)
                .map(|(_, entry)| &entry.descriptor)
            {
                Some(FileDescriptor::Epoll(child)) => {
                    valid_nesting::<R>(child, parent, table, depth + 1)
                }
                _ => true,
            }
        })
}
pub(super) async fn epoll_wait<
    R: Resources,
    M: UserMemory,
    O: Stdio + Clock + System + super::socket::Network<R::Network> + Drm<R>,
>(
    abi: Abi,
    process: &Process<R>,
    args: [u64; 6],
    memory: &mut M,
    io: &O,
    has_mask: bool,
) -> SyscallOutcome {
    const NETWORK_REPOLL_NANOS: u64 = 1_000_000;
    let epoll = {
        let table = process.shared.descriptors.lock();
        let Some(entry) = table.get_entry(args[0] as u32 as i32) else {
            return SyscallOutcome::Return(errno(EBADF));
        };
        let FileDescriptor::Epoll(epoll) = &entry.descriptor else {
            return SyscallOutcome::Return(errno(EINVAL));
        };
        epoll.clone()
    };
    let data = abi.epoll_data_offset();
    let size = data + 8;
    let maxevents = args[2] as i32;
    if maxevents <= 0 || maxevents as u64 > i32::MAX as u64 / size as u64 {
        return SyscallOutcome::Return(errno(EINVAL));
    }
    let installed_mask = if has_mask && args[4] != 0 {
        if args[5] != 8 {
            return SyscallOutcome::Return(errno(EINVAL));
        }
        let mut mask_bytes = [0u8; 8];
        if memory.read(args[4], &mut mask_bytes).await.is_err() {
            return SyscallOutcome::Return(errno(EFAULT));
        }
        process
            .signals
            .push_temp_mask(SignalSet::from_bits(u64::from_le_bytes(mask_bytes)));
        true
    } else {
        false
    };
    let timeout = args[3] as i32;
    let deadline =
        (timeout >= 0).then(|| io.now_nanos().saturating_add(timeout as u64 * 1_000_000));
    loop {
        let mut wait_set = poll::WaitSet::default();
        // Snapshot interests and their non-socket readiness synchronously under
        // the descriptor table lock; socket readiness probes are async and run
        // after the spin lock is dropped.
        let snapshot: Vec<_> = {
            let guard = process.shared.descriptors.lock();
            let interests = epoll.interests();
            poll::arm_epoll_waits::<R, O>(process, &epoll, &guard, io, &mut wait_set);
            interests
                .into_iter()
                .filter_map(|interest| {
                    let (_, target) =
                        guard.resolve_description(interest.fd, &interest.description)?;
                    let epoch = match &target.descriptor {
                        FileDescriptor::Timer(timer) => {
                            timer.readiness_epoch_at(io.now_nanos(), io.realtime_nanos())
                        }
                        FileDescriptor::Signal(sfd) => ReadinessEpoch {
                            read: sfd
                                .mask_epoch()
                                .wrapping_add(process.shared.signals.signalfd_epoch()),
                            write: 0,
                        },
                        _ => target.descriptor.readiness_epoch(),
                    };
                    if matches!(target.descriptor, FileDescriptor::Socket(_)) {
                        Some((interest, Some(target.clone()), 0, epoch))
                    } else {
                        let events = poll::ready_mask::<R, O>(process, target, &guard, io, true)
                            & (interest.events | EPOLLERR | EPOLLHUP);
                        Some((interest, None, events, epoch))
                    }
                })
                .collect()
        };
        let mut count = 0;
        for (interest, socket_entry, sync_events, epoch) in snapshot {
            let raw_events = match socket_entry {
                Some(entry) => match &entry.descriptor {
                    FileDescriptor::Socket(sock) => {
                        super::socket::socket_epoll_ready(sock, interest.events, io).await
                    }
                    _ => sync_events,
                },
                None => sync_events,
            };
            let sample = ReadinessSample {
                events: raw_events,
                read_ready: raw_events & (EPOLLIN | EPOLLRDNORM | EPOLLRDHUP | EPOLLERR | EPOLLHUP)
                    != 0,
                write_ready: raw_events & (EPOLLOUT | EPOLLWRNORM | EPOLLERR | EPOLLHUP) != 0,
                epoch,
            };
            let events = if interest.edge_triggered {
                epoll.check_edge(interest.fd, &interest.description, sample)
            } else {
                raw_events
            };
            if events == 0 {
                continue;
            }
            let mut event = [0; 16];
            let bytes = &mut event[..size];
            bytes[..4].copy_from_slice(&events.to_le_bytes());
            bytes[data..].copy_from_slice(&interest.data.to_linux().to_le_bytes());
            if memory
                .write(args[1].wrapping_add(count * size as u64), bytes)
                .await
                .is_err()
            {
                if installed_mask {
                    process.signals.restore_temp_mask();
                }
                return SyscallOutcome::Return(if count == 0 { errno(EFAULT) } else { count });
            }
            if interest.one_shot || interest.edge_triggered {
                epoll.delivered(interest.fd, &interest.description, sample);
            }
            count += 1;
            if count == maxevents as u64 {
                break;
            }
        }
        if count != 0 {
            if installed_mask {
                process.signals.restore_temp_mask();
            }
            return SyscallOutcome::Return(count);
        }
        let now = io.now_nanos();
        if deadline.is_some_and(|end| now >= end) {
            if installed_mask {
                process.signals.restore_temp_mask();
            }
            return SyscallOutcome::Return(0);
        }
        let wake_at = wait_set.wake_at(deadline, now, NETWORK_REPOLL_NANOS);
        if poll::wait_once(
            &process.signals,
            wake_at,
            &mut wait_set.waits,
            wait_set.watch_stdin,
            io,
        )
        .await
        {
            // Leave `saved_mask` active (`TIF_RESTORE_SIGMASK`) so signal
            // delivery writes the original mask into `uc_sigmask`.
            return SyscallOutcome::RestartNoHand;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::Waker;

    struct Memory([u8; 64]);
    impl UserMemory for Memory {
        async fn check_writable(&self, address: u64, length: usize) -> Result<(), MemoryFault> {
            let end = address.checked_add(length as u64).ok_or(MemoryFault)?;
            if end <= self.0.len() as u64 {
                Ok(())
            } else {
                Err(MemoryFault)
            }
        }
        async fn read(&self, address: u64, output: &mut [u8]) -> Result<(), MemoryFault> {
            self.check_writable(address, output.len()).await?;
            output.copy_from_slice(&self.0[address as usize..address as usize + output.len()]);
            Ok(())
        }
        async fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryFault> {
            self.check_writable(address, bytes.len()).await?;
            self.0[address as usize..address as usize + bytes.len()].copy_from_slice(bytes);
            Ok(())
        }
        async fn atomic_load_u32(&self, address: u64) -> Result<u32, MemoryFault> {
            let mut bytes = [0; 4];
            self.read(address, &mut bytes).await?;
            Ok(u32::from_le_bytes(bytes))
        }
        fn try_atomic_load_u32(&self, address: u64) -> Result<Option<u32>, MemoryFault> {
            let end = address.checked_add(4).ok_or(MemoryFault)?;
            if end > self.0.len() as u64 {
                return Err(MemoryFault);
            }
            let mut bytes = [0; 4];
            bytes.copy_from_slice(&self.0[address as usize..address as usize + 4]);
            Ok(Some(u32::from_le_bytes(bytes)))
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
            let current = self.atomic_load_u32(address).await?;
            if current == expected {
                self.atomic_store_u32(address, desired).await?;
                Ok(Ok(current))
            } else {
                Ok(Err(current))
            }
        }
    }
    struct TestIo;
    impl super::drm::Drm<NoBacking> for TestIo {}
    impl super::socket::UnixBridge<NoBacking> for TestIo {}
    impl super::Clock for TestIo {
        fn now_nanos(&self) -> u64 {
            0
        }
        async fn sleep_until(&self, _: u64) {
            core::future::pending().await
        }
    }
    impl super::System for TestIo {
        fn realtime_nanos(&self) -> u64 {
            0
        }
        fn set_realtime_nanos(&mut self, _: u64) -> Result<(), Denied> {
            Err(Denied)
        }
        fn cpu_nanos(&self) -> u64 {
            0
        }
        fn fill_random(&mut self, output: &mut [u8]) {
            output.fill(0);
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
            "6.12.0"
        }
    }
    impl Stdio for TestIo {
        async fn write(&mut self, _: Stream, bytes: &[u8]) -> Result<usize, WriteError> {
            Ok(bytes.len())
        }
        async fn read_input(&mut self, _: usize) -> Result<Bytes, Denied> {
            Ok(Bytes::new())
        }
    }
    impl super::super::socket::Network<helios_unix::NoNetwork> for TestIo {
        fn to_ip(&self, address: core::convert::Infallible) -> super::super::socket::IpAddr {
            match address {}
        }
        fn encode_ip(&self, _: super::super::socket::IpAddr) -> core::convert::Infallible {
            unreachable!()
        }
    }
    struct Wakes(AtomicUsize);
    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    #[test]
    fn nested_epoll_suspends_and_event_write_wakes_its_waiter() {
        let event = EventFd::new(0, false);
        let child = Epoll::new();
        let parent = Epoll::new();
        let event_entry = Entry::<NoBacking>::new(FileDescriptor::Event(event.clone()), false);
        let child_entry = Entry::<NoBacking>::new(FileDescriptor::Epoll(child.clone()), false);
        child
            .add(Interest {
                fd: 0,
                description: event_entry.open_description(),
                events: EPOLLIN,
                data: 123,
                one_shot: false,
                edge_triggered: false,
            })
            .unwrap();
        parent
            .add(Interest {
                fd: 1,
                description: child_entry.open_description(),
                events: EPOLLIN,
                data: 456,
                one_shot: false,
                edge_triggered: false,
            })
            .unwrap();
        let descriptors = DescriptorSlots::<Entry<NoBacking>>::from_entries(alloc::vec![
            Some(event_entry),
            Some(child_entry),
            Some(Entry::<NoBacking>::new(
                FileDescriptor::Epoll(parent),
                false
            )),
        ]);
        let process = Process::<NoBacking>::with_descriptors(
            Abi::X86_64,
            NonZeroU32::new(1).unwrap(),
            0x40_0000,
            descriptors,
            Start::default(),
        );
        let mut memory = Memory([0; 64]);
        let wakes = Arc::new(Wakes(AtomicUsize::new(0)));
        let waker = Waker::from(wakes.clone());
        let mut context = Context::from_waker(&waker);
        {
            let mut future = core::pin::pin!(epoll_wait::<NoBacking, _, _>(
                Abi::X86_64,
                &process,
                [2, 0, 1, u64::MAX, 0, 0],
                &mut memory,
                &TestIo,
                false
            ));
            assert!(future.as_mut().poll(&mut context).is_pending());
            event.write(1).unwrap();
            assert!(wakes.0.load(Ordering::Relaxed) > 0);
            assert_eq!(
                future.as_mut().poll(&mut context),
                Poll::Ready(SyscallOutcome::Return(1))
            );
        }
        assert_eq!(
            u32::from_le_bytes(memory.0[..4].try_into().unwrap()),
            EPOLLIN
        );
        assert_eq!(u64::from_le_bytes(memory.0[4..12].try_into().unwrap()), 456);
        assert_eq!(event.try_read(), Ok(1));
    }

    #[test]
    fn epoll_et_suppresses_undrained_pipe_and_wakes_on_new_write() {
        let (writer, reader) = byte_channel();
        let epoll = Epoll::new();
        let pipe_entry = Entry::<NoBacking>::new(
            FileDescriptor::PipeRead {
                reader: reader.clone(),
                inode: helios_unix::PipeInode::default(),
            },
            false,
        );
        epoll
            .add(Interest {
                fd: 0,
                description: pipe_entry.open_description(),
                events: EPOLLIN,
                data: 0xaa,
                one_shot: false,
                edge_triggered: true,
            })
            .unwrap();
        let descriptors = DescriptorSlots::<Entry<NoBacking>>::from_entries(alloc::vec![
            Some(pipe_entry),
            Some(Entry::<NoBacking>::new(FileDescriptor::Epoll(epoll), false,)),
        ]);
        let process = Process::<NoBacking>::with_descriptors(
            Abi::X86_64,
            NonZeroU32::new(1).unwrap(),
            0x40_0000,
            descriptors,
            Start::default(),
        );
        assert_eq!(
            writer.try_write(Bytes::from_static(b"abcdef")),
            TryWrite::Written
        );

        let mut memory = Memory([0; 64]);
        let wakes = Arc::new(Wakes(AtomicUsize::new(0)));
        let waker = Waker::from(wakes.clone());
        let mut context = Context::from_waker(&waker);

        // First wait reports the initial unread data.
        {
            let mut future = core::pin::pin!(epoll_wait::<NoBacking, _, _>(
                Abi::X86_64,
                &process,
                [1, 0, 1, 0, 0, 0],
                &mut memory,
                &TestIo,
                false
            ));
            assert_eq!(
                future.as_mut().poll(&mut context),
                Poll::Ready(SyscallOutcome::Return(1))
            );
        }
        assert_eq!(
            u32::from_le_bytes(memory.0[..4].try_into().unwrap()),
            EPOLLIN
        );

        // Partial read leaves 4 bytes buffered: next blocking wait must park
        // rather than re-delivering the undrained level, then wake when new
        // bytes arrive.
        let TryRead::Ready(chunk) = reader.try_read_limit(2) else {
            panic!("expected partial read from pipe");
        };
        assert_eq!(&chunk[..], b"ab");
        {
            let mut future = core::pin::pin!(epoll_wait::<NoBacking, _, _>(
                Abi::X86_64,
                &process,
                [1, 0, 1, u64::MAX, 0, 0],
                &mut memory,
                &TestIo,
                false
            ));
            assert!(future.as_mut().poll(&mut context).is_pending());
            let before = wakes.0.load(Ordering::Relaxed);
            assert_eq!(
                writer.try_write(Bytes::from_static(b"gh")),
                TryWrite::Written
            );
            assert!(wakes.0.load(Ordering::Relaxed) > before);
            assert_eq!(
                future.as_mut().poll(&mut context),
                Poll::Ready(SyscallOutcome::Return(1))
            );
        }
    }

    #[test]
    fn epoll_drops_closed_fd_and_does_not_poll_reused_number() {
        let epoll = Epoll::new();
        let first_event = EventFd::new(1, false);
        let first_entry = Entry::<NoBacking>::new(FileDescriptor::Event(first_event), false);
        epoll
            .add(Interest {
                fd: 0,
                description: first_entry.open_description(),
                events: EPOLLIN,
                data: 0x11,
                one_shot: false,
                edge_triggered: false,
            })
            .unwrap();
        let descriptors = DescriptorSlots::<Entry<NoBacking>>::from_entries(alloc::vec![
            Some(first_entry),
            Some(Entry::<NoBacking>::new(FileDescriptor::Epoll(epoll), false,)),
        ]);
        let process = Process::<NoBacking>::with_descriptors(
            Abi::X86_64,
            NonZeroU32::new(1).unwrap(),
            0x40_0000,
            descriptors,
            Start::default(),
        );

        // Close fd 0 and reuse slot 0 for a brand-new readable eventfd.
        process.shared.descriptors.lock().close(0).unwrap();
        let reused_fd = process
            .shared
            .descriptors
            .lock()
            .insert_entry(Entry::<NoBacking>::new(
                FileDescriptor::Event(EventFd::new(1, false)),
                false,
            ))
            .unwrap();
        assert_eq!(reused_fd, 0);

        let mut memory = Memory([0; 64]);
        let wakes = Arc::new(Wakes(AtomicUsize::new(0)));
        let waker = Waker::from(wakes);
        let mut context = Context::from_waker(&waker);
        let mut future = core::pin::pin!(epoll_wait::<NoBacking, _, _>(
            Abi::X86_64,
            &process,
            [1, 0, 1, 0, 0, 0],
            &mut memory,
            &TestIo,
            false
        ));
        assert_eq!(
            future.as_mut().poll(&mut context),
            Poll::Ready(SyscallOutcome::Return(0))
        );
    }
}
