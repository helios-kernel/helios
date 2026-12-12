//! Event-oriented anonymous file descriptors:
//! - `timerfd_create`, `timerfd_settime`, `timerfd_gettime` (`fs/timerfd.c`)
//! - `signalfd`, `signalfd4` (`fs/signalfd.c`)
//! - `pidfd_open`, `pidfd_send_signal` (`kernel/pid.c`, `kernel/signal.c`)
//!
//! Semantics and error codes follow Linux v6.12.

use helios_unix::{
    FDFLAG_NONBLOCK, FileDescriptor, SignalFd, SignalSet, TimerClock, TimerFd, TimerSpec,
};

use super::io::{Clock, descriptor_errno};
use super::signal::{can_signal, decode_optional_signal};
use super::{
    EBADF, EFAULT, EINVAL, EPERM, ESRCH, Entry, Process, Resources, System, UserMemory, errno,
};
use crate::signal_frame::{SI_TKILL, SIGINFO_SIZE, SigInfo, SigInfoPayload};

// Linux UAPI `include/uapi/linux/time.h`, `timerfd.h`, `signalfd.h`, `pidfd.h`.
const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_BOOTTIME: i32 = 7;

const O_NONBLOCK_LINUX: u64 = 0x800;
const O_CLOEXEC_LINUX: u64 = 0x80000;

const TFD_NONBLOCK: u64 = O_NONBLOCK_LINUX;
const TFD_CLOEXEC: u64 = O_CLOEXEC_LINUX;
const TFD_TIMER_ABSTIME: u64 = 1 << 0;
const TFD_TIMER_CANCEL_ON_SET: u64 = 1 << 1;

const SFD_NONBLOCK: u64 = O_NONBLOCK_LINUX;
const SFD_CLOEXEC: u64 = O_CLOEXEC_LINUX;

const PIDFD_NONBLOCK: u64 = O_NONBLOCK_LINUX;

const ITIMERSPEC_BYTES: usize = 32;
const SIGSET_BYTES: u64 = 8;
const NANOS_PER_SEC: u64 = 1_000_000_000;

fn parse_timespec_pair(raw: &[u8; ITIMERSPEC_BYTES]) -> Result<TimerSpec, u64> {
    let parse_one = |offset: usize| -> Result<u64, u64> {
        let sec = i64::from_le_bytes(raw[offset..offset + 8].try_into().unwrap());
        let nsec = i64::from_le_bytes(raw[offset + 8..offset + 16].try_into().unwrap());
        if sec < 0 || !(0..NANOS_PER_SEC as i64).contains(&nsec) {
            return Err(errno(EINVAL));
        }
        Ok((sec as u64)
            .saturating_mul(NANOS_PER_SEC)
            .saturating_add(nsec as u64))
    };
    let interval_ns = parse_one(0)?;
    let value_ns = parse_one(16)?;
    Ok(TimerSpec {
        value_ns,
        interval_ns,
    })
}

fn encode_timespec_pair(spec: TimerSpec) -> [u8; ITIMERSPEC_BYTES] {
    let mut raw = [0u8; ITIMERSPEC_BYTES];
    let write_one = |buf: &mut [u8], offset: usize, nanos: u64| {
        let sec = (nanos / NANOS_PER_SEC) as i64;
        let nsec = (nanos % NANOS_PER_SEC) as i64;
        buf[offset..offset + 8].copy_from_slice(&sec.to_le_bytes());
        buf[offset + 8..offset + 16].copy_from_slice(&nsec.to_le_bytes());
    };
    write_one(&mut raw, 0, spec.interval_ns);
    write_one(&mut raw, 16, spec.value_ns);
    raw
}

/// `timerfd_create(clockid, flags)` (`fs/timerfd.c`, x86-64: 283, aarch64: 85).
pub(super) fn timerfd_create<R: Resources>(process: &Process<R>, args: [u64; 6]) -> u64 {
    let clock = match args[0] as i32 {
        CLOCK_REALTIME => TimerClock::Realtime,
        CLOCK_MONOTONIC | CLOCK_BOOTTIME => TimerClock::Monotonic,
        _ => return errno(EINVAL),
    };
    let flags = args[1] as u32 as u64;
    if flags & !(TFD_CLOEXEC | TFD_NONBLOCK) != 0 {
        return errno(EINVAL);
    }
    let entry = Entry::<R>::new(
        FileDescriptor::Timer(TimerFd::new(clock)),
        flags & TFD_CLOEXEC != 0,
    );
    if flags & TFD_NONBLOCK != 0 {
        entry.set_fdflags(FDFLAG_NONBLOCK);
    }
    process
        .shared
        .descriptors
        .lock()
        .insert_entry(entry)
        .map_or_else(descriptor_errno, u64::from)
}

/// `timerfd_settime(fd, flags, new_value, old_value)` (`fs/timerfd.c`,
/// x86-64: 286, aarch64: 86).
pub(super) async fn timerfd_settime<R: Resources, M: UserMemory, O: Clock + System>(
    process: &Process<R>,
    args: [u64; 6],
    memory: &mut M,
    io: &O,
) -> u64 {
    let fd = args[0] as u32 as i32;
    let flags = args[1] as u32 as u64;
    let new_ptr = args[2];
    let old_ptr = args[3];

    if flags & !(TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET) != 0 {
        return errno(EINVAL);
    }
    let timer = {
        let table = process.shared.descriptors.lock();
        let Some(entry) = table.get_entry(fd) else {
            return errno(EBADF);
        };
        match &entry.descriptor {
            FileDescriptor::Timer(timer) => timer.clone(),
            _ => return errno(EINVAL),
        }
    };
    if new_ptr == 0 {
        return errno(EFAULT);
    }
    let mut raw_new = [0u8; ITIMERSPEC_BYTES];
    if memory.read(new_ptr, &mut raw_new).await.is_err() {
        return errno(EFAULT);
    }
    let spec = match parse_timespec_pair(&raw_new) {
        Ok(spec) => spec,
        Err(err) => return err,
    };
    if old_ptr != 0
        && memory
            .check_writable(old_ptr, ITIMERSPEC_BYTES)
            .await
            .is_err()
    {
        return errno(EFAULT);
    }
    let abstime = flags & TFD_TIMER_ABSTIME != 0;
    let old = timer.settime(spec, abstime, io.now_nanos(), io.realtime_nanos());
    if old_ptr != 0
        && memory
            .write(old_ptr, &encode_timespec_pair(old))
            .await
            .is_err()
    {
        return errno(EFAULT);
    }
    0
}

/// `timerfd_gettime(fd, curr_value)` (`fs/timerfd.c`, x86-64: 287, aarch64: 87).
pub(super) async fn timerfd_gettime<R: Resources, M: UserMemory, O: Clock + System>(
    process: &Process<R>,
    args: [u64; 6],
    memory: &mut M,
    io: &O,
) -> u64 {
    let fd = args[0] as u32 as i32;
    let curr_ptr = args[1];
    let timer = {
        let table = process.shared.descriptors.lock();
        let Some(entry) = table.get_entry(fd) else {
            return errno(EBADF);
        };
        match &entry.descriptor {
            FileDescriptor::Timer(timer) => timer.clone(),
            _ => return errno(EINVAL),
        }
    };
    if curr_ptr == 0 {
        return errno(EFAULT);
    }
    let curr = timer.gettime(io.now_nanos(), io.realtime_nanos());
    if memory
        .write(curr_ptr, &encode_timespec_pair(curr))
        .await
        .is_err()
    {
        return errno(EFAULT);
    }
    0
}

/// `signalfd(fd, mask, sizemask)` (x86-64: 282) and
/// `signalfd4(fd, mask, sizemask, flags)` (x86-64: 289, aarch64: 74)
/// (`fs/signalfd.c` `do_signalfd4`).
pub(super) async fn signalfd<R: Resources, M: UserMemory>(
    process: &Process<R>,
    args: [u64; 6],
    memory: &M,
    has_flags: bool,
) -> u64 {
    let ufd = args[0] as u32 as i32;
    let mask_ptr = args[1];
    let sizemask = args[2];
    let flags = if has_flags { args[3] as u32 as u64 } else { 0 };

    if flags & !(SFD_CLOEXEC | SFD_NONBLOCK) != 0 {
        return errno(EINVAL);
    }
    if sizemask != SIGSET_BYTES {
        return errno(EINVAL);
    }
    if mask_ptr == 0 {
        return errno(EFAULT);
    }
    let mut raw_mask = [0u8; 8];
    if memory.read(mask_ptr, &mut raw_mask).await.is_err() {
        return errno(EFAULT);
    }
    let mask = SignalSet::from_bits(u64::from_le_bytes(raw_mask));

    let mut table = process.shared.descriptors.lock();
    if ufd == -1 {
        let entry = Entry::<R>::new(
            FileDescriptor::Signal(SignalFd::new(mask)),
            flags & SFD_CLOEXEC != 0,
        );
        if flags & SFD_NONBLOCK != 0 {
            entry.set_fdflags(FDFLAG_NONBLOCK);
        }
        table
            .insert_entry(entry)
            .map_or_else(descriptor_errno, u64::from)
    } else {
        let Some(entry) = table.get_entry(ufd) else {
            return errno(EBADF);
        };
        let FileDescriptor::Signal(sfd) = &entry.descriptor else {
            return errno(EINVAL);
        };
        sfd.set_mask(mask);
        ufd as u32 as u64
    }
}

/// `pidfd_open(pid, flags)` (`kernel/pid.c`, x86-64: 434, aarch64: 434).
pub(super) fn pidfd_open<R: Resources>(process: &Process<R>, args: [u64; 6]) -> u64 {
    let pid = args[0] as i32;
    let flags = args[1] as u32 as u64;
    if flags & !PIDFD_NONBLOCK != 0 || pid <= 0 {
        return errno(EINVAL);
    }
    let handle = match process.shared.pids.open_pidfd(pid as u32) {
        Ok(handle) => handle,
        Err(err) => return errno(err),
    };
    // `pidfd_open(2)` always sets `O_CLOEXEC` on the returned descriptor.
    let entry = Entry::<R>::new(FileDescriptor::PidFd(handle), true);
    if flags & PIDFD_NONBLOCK != 0 {
        entry.set_fdflags(FDFLAG_NONBLOCK);
    }
    process
        .shared
        .descriptors
        .lock()
        .insert_entry(entry)
        .map_or_else(descriptor_errno, u64::from)
}

struct ParsedUserSigInfo {
    errno: i32,
    code: i32,
    pid: u32,
    uid: u32,
    value: u64,
}

/// `pidfd_send_signal(pidfd, sig, info, flags)` (`kernel/signal.c`,
/// x86-64: 424, aarch64: 424).
pub(super) async fn pidfd_send_signal<R: Resources, M: UserMemory>(
    process: &Process<R>,
    args: [u64; 6],
    memory: &M,
) -> u64 {
    let pidfd_num = args[0] as u32 as i32;
    let sig_raw = args[1] as i32;
    let info_ptr = args[2];
    let flags = args[3] as u32;

    if flags != 0 {
        return errno(EINVAL);
    }
    let signal = match decode_optional_signal(sig_raw) {
        Ok(sig) => sig,
        Err(err) => return err,
    };
    let handle = {
        let table = process.shared.descriptors.lock();
        let Some(entry) = table.get_entry(pidfd_num) else {
            return errno(EBADF);
        };
        match &entry.descriptor {
            FileDescriptor::PidFd(handle) => handle.clone(),
            _ => return errno(EBADF),
        }
    };

    let parsed_info = if info_ptr != 0 {
        let mut raw = [0u8; SIGINFO_SIZE];
        if memory.read(info_ptr, &mut raw).await.is_err() {
            return errno(EFAULT);
        }
        Some(ParsedUserSigInfo {
            errno: i32::from_le_bytes(raw[4..8].try_into().unwrap()),
            code: i32::from_le_bytes(raw[8..12].try_into().unwrap()),
            pid: u32::from_le_bytes(raw[16..20].try_into().unwrap()),
            uid: u32::from_le_bytes(raw[20..24].try_into().unwrap()),
            value: u64::from_le_bytes(raw[24..32].try_into().unwrap()),
        })
    } else {
        None
    };

    let Some((target_signals, target_creds, target_user_ns)) =
        process.shared.pids.lookup_process_by_pidfd(&handle)
    else {
        return errno(ESRCH);
    };

    let caller_tgid = process.pid();
    let caller_creds = process.credentials.lock().clone();
    let caller_user_ns = process.user_ns();
    let target_creds = target_creds.lock().clone();
    let target_uns = target_user_ns.lock().clone();

    if let Some(ref info) = parsed_info
        && (info.code >= 0 || info.code == SI_TKILL)
        && handle.pid() != caller_tgid
    {
        return errno(EPERM);
    }
    if !can_signal(
        &process.shared.pids,
        &caller_user_ns,
        caller_tgid,
        &caller_creds,
        &target_uns,
        handle.pid(),
        &target_creds,
        signal,
    ) {
        return errno(EPERM);
    }

    if let Some(sig) = signal {
        let siginfo = match parsed_info {
            Some(info) => SigInfo {
                signo: sig,
                errno: info.errno,
                code: info.code,
                payload: SigInfoPayload::Queue {
                    pid: info.pid,
                    uid: info.uid,
                    value: info.value,
                },
            },
            None => SigInfo::from_kill(sig, caller_tgid.get(), caller_creds.user.real),
        };
        if target_signals.raise_process_from_ns(siginfo, process.shared.pids.level()) {
            process.shared.pids.mark_continued(handle.pid());
        }
    }
    0
}
