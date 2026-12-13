use super::*;
use crate::memory::SwapFaultError;

pub(super) fn add_wasix_epoll_imports<CpuImpl, Net, StorageImpl, VsockImpl>(
    linker: &mut CoreLinker<Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
) -> Result<(), ProgramExecError>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    linker
        .func_wrap(
            WASIX_MODULE,
            "epoll_create",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             ret_fd: i32|
             -> i32 { wasix_epoll_create(&mut caller, ret_fd as u32) },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            WASIX_MODULE,
            "epoll_ctl",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             epfd: i32,
             op: i32,
             fd: i32,
             event: i32|
             -> i32 { wasix_epoll_ctl(&mut caller, epfd, op, fd, event as u32) },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            WASIX_MODULE,
            "epoll_wait",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (epfd, events, maxevents, timeout, ret_nevents): (i32, i32, i32, i64, i32)| {
                Box::new(async move {
                    // A page of the guest's that could not be read back is
                    // memory it has lost: it traps rather than reading an
                    // errno out of memory that is not there.
                    let errno = wasix_epoll_wait(
                        &mut caller,
                        epfd,
                        events as u32,
                        maxevents,
                        timeout,
                        ret_nevents as u32,
                    )
                    .await
                    .map_err(wasmtime::Error::new)?;
                    p1_finish_errno_call(&mut caller, errno).await
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    Ok(())
}

pub(super) fn wasix_epoll_create<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    ret_fd: u32,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let Some(memory) = p1_memory(caller) else {
        return p1::errno::FAULT;
    };
    let fd = match caller
        .data_mut()
        .descriptors
        .insert(Preview1Descriptor::Epoll(EpollDescriptor::new()))
    {
        Ok(fd) => fd,
        Err(errno) => return errno,
    };
    p1_write_u32(caller, memory, GuestAddress::wasm32(ret_fd), fd)
}

struct DecodedEpollEvent {
    events: u32,
    one_shot: bool,
    edge_triggered: bool,
    data: EpollUserData,
}

pub(super) fn wasix_epoll_ctl<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    epfd: i32,
    op: i32,
    fd: i32,
    event: u32,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let precheck = caller.data().descriptors.with(|descriptors| {
        match descriptors.get(epfd) {
            Some(Preview1Descriptor::Epoll(_)) => {}
            Some(_) => return p1::errno::INVAL,
            None => return p1::errno::BADF,
        }
        if descriptors.get(fd).is_none() {
            return p1::errno::BADF;
        }
        p1::errno::SUCCESS
    });
    if precheck != p1::errno::SUCCESS {
        return precheck;
    }
    let decoded = if op == WASIX_EPOLL_CTL_DEL {
        None
    } else {
        let Some(memory) = p1_memory(caller) else {
            return p1::errno::FAULT;
        };
        match wasix_read_epoll_event(caller, memory, GuestAddress::wasm32(event)) {
            Ok(event) => Some(event),
            Err(errno) => return errno,
        }
    };
    caller.data().descriptors.with(|descriptors| {
        let Some(Preview1Descriptor::Epoll(epoll)) = descriptors.get(epfd) else {
            return p1::errno::BADF;
        };
        let Some(target) = descriptors.get_entry(fd) else {
            return p1::errno::BADF;
        };
        let description = target.open_description();
        let result = match (op, decoded) {
            (WASIX_EPOLL_CTL_ADD, Some(decoded)) => epoll.add(EpollInterest {
                fd,
                description,
                events: decoded.events,
                one_shot: decoded.one_shot,
                edge_triggered: decoded.edge_triggered,
                data: decoded.data,
            }),
            (WASIX_EPOLL_CTL_MOD, Some(decoded)) => epoll.modify(EpollInterest {
                fd,
                description,
                events: decoded.events,
                one_shot: decoded.one_shot,
                edge_triggered: decoded.edge_triggered,
                data: decoded.data,
            }),
            (WASIX_EPOLL_CTL_DEL, None) => epoll.remove(fd, &description),
            _ => return p1::errno::INVAL,
        };
        match result {
            Ok(()) => p1::errno::SUCCESS,
            Err(helios_unix::InterestError::Exists) => p1::errno::EXIST,
            Err(helios_unix::InterestError::NotFound) => p1::errno::NOENT,
        }
    })
}

pub(super) async fn wasix_epoll_wait<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    epfd: i32,
    events: u32,
    maxevents: i32,
    timeout: i64,
    ret_nevents: u32,
) -> Result<i32, SwapFaultError>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    if maxevents <= 0 {
        return Ok(p1::errno::INVAL);
    }
    let Some(memory) = p1_async_memory(caller) else {
        return Ok(p1::errno::FAULT);
    };
    let maxevents = match u32::try_from(maxevents) {
        Ok(maxevents) => maxevents,
        Err(_) => return Ok(p1::errno::INVAL),
    };
    let epoll = match caller
        .data()
        .descriptors
        .with(|descriptors| match descriptors.get(epfd) {
            Some(Preview1Descriptor::Epoll(epoll)) => Ok(epoll.clone()),
            Some(_) => Err(p1::errno::INVAL),
            None => Err(p1::errno::BADF),
        }) {
        Ok(epoll) => epoll,
        Err(errno) => return Ok(errno),
    };
    // A negative timeout blocks indefinitely; otherwise anchor the deadline
    // once so the wait loop cannot restart its countdown on every re-probe.
    let deadline_nanos = if timeout < 0 {
        None
    } else {
        Some(caller.data().now_nanos().saturating_add(timeout as u64))
    };

    let (ready, deliveries) = loop {
        // Arm the interests before testing them: a waiter's notification
        // generation is sampled when it is built, so a byte landing
        // between a descriptor's probe and its waiter's creation would be
        // invisible to the parked wait.
        let mut wait = match wasix_epoll_wait_set(caller, epfd) {
            Ok(wait) => wait,
            Err(errno) => return Ok(errno),
        };
        let (ready, deliveries) = wasix_collect_epoll_events(caller, &epoll, maxevents).await;
        if !ready.is_empty() {
            break (ready, deliveries);
        }
        let remaining = match deadline_nanos {
            None => None,
            Some(deadline) => {
                let now = caller.data().now_nanos();
                if now >= deadline {
                    // Includes `timeout == 0`, which makes epoll_wait a
                    // non-blocking readiness snapshot.
                    break (ready, deliveries);
                }
                Some(Duration::from_nanos(deadline - now))
            }
        };
        if caller.data().has_deliverable_catch() {
            return Ok(p1::errno::INTR);
        }
        let timer = caller.data().timer();
        let signals = caller.data().signals();
        let active_handlers = caller.data().active_signal_handlers;
        if p1_wait_step(&timer, &mut wait, remaining, &signals, active_handlers).await {
            return Ok(p1::errno::INTR);
        }
    };

    let returned = match u32::try_from(ready.len()) {
        Ok(returned) => returned,
        Err(_) => return Ok(p1::errno::OVERFLOW),
    };
    // The wait above awaited, so the guest's pages are checked again here,
    // in the poll that writes them.
    let written = wasix_write_epoll_events(
        &memory,
        GuestAddress::wasm32(events),
        &ready,
        GuestAddress::wasm32(ret_nevents),
        returned,
    )
    .await;
    match written {
        Ok(()) => {
            for (fd, description, sample) in deliveries {
                epoll.delivered(fd, &description, sample);
            }
            Ok(p1::errno::SUCCESS)
        }
        Err(GuestAccessError::OutOfBounds) => Ok(p1::errno::FAULT),
        Err(GuestAccessError::Swap(error)) => Err(error),
    }
}

/// Lays `ready` out as the guest's `epoll_event` records at `events` and
/// stores their count, `returned`, at `ret_nevents`, each write in the
/// poll that found its pages present.
pub(super) async fn wasix_write_epoll_events(
    memory: &Preview1AsyncMemory,
    events: GuestAddress,
    ready: &[EpollInterest],
    ret_nevents: GuestAddress,
    returned: u32,
) -> Result<(), GuestAccessError> {
    let event_size = WASIX_EPOLL_EVENT_SIZE as usize;
    memory
        .with_write_slot(events, ready.len() * event_size, |mut slot| {
            let mut record = [0_u8; WASIX_EPOLL_EVENT_SIZE as usize];
            for (index, event) in ready.iter().enumerate() {
                record.fill(0);
                wasix_encode_epoll_event(event, &mut record);
                slot.write_at(index * event_size, &record);
            }
        })
        .await?;
    memory.write_u32(ret_nevents, returned).await
}

pub(super) fn poll_epoll_wait_targets(
    targets: &mut [EpollWaitTarget],
    cx: &mut Context<'_>,
) -> Poll<()> {
    for target in targets {
        if target.poll(cx).is_ready() {
            return Poll::Ready(());
        }
    }
    Poll::Pending
}

/// Collect everything the registered interests need in order to be woken.
///
/// This used to build wait targets only for pipes, socketpairs and eventfds,
/// so `epoll_wait` on a TCP/UDP socket or on stdin had nothing to wait on:
/// with an infinite timeout it parked forever, and with a timeout it always
/// timed out. `p1_add_wait_target` covers every descriptor kind, flagging the
/// poll-driven ones for re-probing.
pub(super) fn wasix_epoll_wait_set<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    epfd: i32,
) -> Result<P1WaitSet, i32>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let targets = caller
        .data()
        .descriptors
        .with(|descriptors| match descriptors.get(epfd) {
            Some(Preview1Descriptor::Epoll(epoll)) => Ok(epoll
                .interests()
                .into_iter()
                .filter_map(|interest| {
                    let (live_fd, _) =
                        descriptors.resolve_description(interest.fd, &interest.description)?;
                    Some((live_fd, interest.events, interest.edge_triggered))
                })
                .collect::<Vec<_>>()),
            Some(_) => Err(p1::errno::INVAL),
            None => Err(p1::errno::BADF),
        })?;
    let mut wait = P1WaitSet::new();
    for (live_fd, events, edge_triggered) in targets {
        if events & WASIX_EPOLL_TYPE_EPOLLIN != 0 {
            p1_add_epoll_wait_target(
                caller.data(),
                live_fd,
                P1_EVENTTYPE_FD_READ,
                edge_triggered,
                &mut wait,
            );
        }
        if events & WASIX_EPOLL_TYPE_EPOLLOUT != 0 {
            p1_add_epoll_wait_target(
                caller.data(),
                live_fd,
                P1_EVENTTYPE_FD_WRITE,
                edge_triggered,
                &mut wait,
            );
        }
    }
    Ok(wait)
}

fn wasix_read_epoll_event<T>(
    caller: &mut Caller<'_, T>,
    memory: Preview1Memory,
    ptr: GuestAddress,
) -> Result<DecodedEpollEvent, i32> {
    let events = p1_try_read_u32(caller, memory, ptr).map_err(|_| p1::errno::FAULT)?;
    let user_data = EpollUserData {
        ptr: p1_try_read_u32(
            caller,
            memory,
            ptr.offset(u64::from(WASIX_EPOLL_EVENT_DATA_OFFSET)),
        )
        .map_err(|_| p1::errno::FAULT)?,
        fd: p1_try_read_u32(
            caller,
            memory,
            ptr.offset(u64::from(WASIX_EPOLL_EVENT_DATA_FD_OFFSET)),
        )
        .map_err(|_| p1::errno::FAULT)?,
        data1: p1_try_read_u32(
            caller,
            memory,
            ptr.offset(u64::from(WASIX_EPOLL_EVENT_DATA1_OFFSET)),
        )
        .map_err(|_| p1::errno::FAULT)?,
        data2: p1_try_read_u64(
            caller,
            memory,
            ptr.offset(u64::from(WASIX_EPOLL_EVENT_DATA2_OFFSET)),
        )
        .map_err(|_| p1::errno::FAULT)?,
    };
    Ok(DecodedEpollEvent {
        events: events & !(WASIX_EPOLL_TYPE_EPOLLONESHOT | WASIX_EPOLL_TYPE_EPOLLET),
        one_shot: events & WASIX_EPOLL_TYPE_EPOLLONESHOT != 0,
        edge_triggered: events & WASIX_EPOLL_TYPE_EPOLLET != 0,
        data: user_data,
    })
}

/// Lays `event` out as one WASIX `epoll_event` record, padding zeroed.
/// `record` is exactly [`WASIX_EPOLL_EVENT_SIZE`] bytes.
pub(super) fn wasix_encode_epoll_event(event: &EpollInterest, record: &mut [u8]) {
    let mut field = |offset: u32, bytes: &[u8]| {
        let offset = offset as usize;
        record[offset..offset + bytes.len()].copy_from_slice(bytes);
    };
    field(0, &event.events.to_le_bytes());
    field(WASIX_EPOLL_EVENT_PADDING_OFFSET, &0_u32.to_le_bytes());
    field(WASIX_EPOLL_EVENT_DATA_OFFSET, &event.data.ptr.to_le_bytes());
    field(
        WASIX_EPOLL_EVENT_DATA_FD_OFFSET,
        &event.data.fd.to_le_bytes(),
    );
    field(
        WASIX_EPOLL_EVENT_DATA1_OFFSET,
        &event.data.data1.to_le_bytes(),
    );
    field(WASIX_EPOLL_EVENT_DATA_PADDING_OFFSET, &0_u32.to_le_bytes());
    field(
        WASIX_EPOLL_EVENT_DATA2_OFFSET,
        &event.data.data2.to_le_bytes(),
    );
}

fn wasix_descriptor_readiness_epoch<CpuImpl, Net, StorageImpl, VsockImpl>(
    descriptor: &Preview1Descriptor<Net, VsockImpl>,
    store: &Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>,
) -> helios_unix::ReadinessEpoch
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    if let Preview1Descriptor::Stdin { .. } = descriptor {
        return match store.output_mode.stdin_route() {
            crate::ComponentInputRoute::Child(stdin_rx) => helios_unix::ReadinessEpoch {
                read: stdin_rx.read_generation(),
                write: 0,
            },
            crate::ComponentInputRoute::Serial
            | crate::ComponentInputRoute::Closed
            | crate::ComponentInputRoute::File(_) => helios_unix::ReadinessEpoch::default(),
        };
    }
    descriptor.readiness_epoch()
}

type EpollDelivery = (
    i32,
    helios_unix::OpenDescriptionToken,
    helios_unix::ReadinessSample,
);

pub(super) async fn wasix_collect_epoll_events<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    epoll: &EpollDescriptor,
    maxevents: u32,
) -> (Vec<EpollInterest>, Vec<EpollDelivery>)
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let interests = epoll.interests();
    let mut ready = Vec::new();
    let mut deliveries = Vec::new();
    for mut interest in interests {
        if ready.len() >= maxevents as usize {
            break;
        }
        let resolved = caller.data().descriptors.with(|descriptors| {
            descriptors
                .resolve_description(interest.fd, &interest.description)
                .map(|(live_fd, entry)| {
                    (
                        live_fd,
                        wasix_descriptor_readiness_epoch(&entry.descriptor, caller.data()),
                    )
                })
        });
        let Some((live_fd, epoch)) = resolved else {
            continue;
        };
        let raw_events = wasix_epoll_ready_mask(caller, live_fd, interest.events).await;
        if !interest.description.is_alive() {
            continue;
        }
        let sample = helios_unix::ReadinessSample {
            events: raw_events,
            read_ready: raw_events
                & (WASIX_EPOLL_TYPE_EPOLLIN
                    | WASIX_EPOLL_TYPE_EPOLLERR
                    | WASIX_EPOLL_TYPE_EPOLLHUP)
                != 0,
            write_ready: raw_events
                & (WASIX_EPOLL_TYPE_EPOLLOUT
                    | WASIX_EPOLL_TYPE_EPOLLERR
                    | WASIX_EPOLL_TYPE_EPOLLHUP)
                != 0,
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
        if interest.one_shot || interest.edge_triggered {
            deliveries.push((interest.fd, interest.description.clone(), sample));
        }
        interest.events = events;
        ready.push(interest);
    }
    (ready, deliveries)
}

/// Compute the ready mask for one registered interest.
///
/// The old mask required a non-zero byte count for `EPOLLIN`. Sockets and
/// regular files reported `Ok(0)` from the probe whether or not they were
/// readable, so they never raised `EPOLLIN`. The tri-state readiness makes
/// "ready with nothing buffered" (end-of-stream, a drained regular file)
/// distinguishable from "would block".
pub(super) async fn wasix_epoll_ready_mask<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    interest: u32,
) -> u32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let Some(descriptor) = caller.data().descriptors.get_cloned(fd) else {
        return 0;
    };
    if let Preview1Descriptor::Socket(socket) = descriptor {
        if matches!(socket.tcp_state(), Some(UnixTcpSocket::Connecting { .. })) {
            let Some(service) = caller.data().runtime_state.network_service() else {
                return WASIX_EPOLL_TYPE_EPOLLERR;
            };
            match wasix_poll_connecting(&socket, &service).await {
                Some(Ok(crate::TcpConnectPoll::Pending)) => return 0,
                Some(Ok(crate::TcpConnectPoll::Connected)) => {}
                Some(Err(_)) => {
                    return (WASIX_EPOLL_TYPE_EPOLLOUT
                        | WASIX_EPOLL_TYPE_EPOLLERR
                        | WASIX_EPOLL_TYPE_EPOLLHUP)
                        & (interest | WASIX_EPOLL_TYPE_EPOLLERR | WASIX_EPOLL_TYPE_EPOLLHUP);
                }
                None => {}
            }
        } else if socket.handle().is_none() && socket.pending_error() != 0 {
            return (WASIX_EPOLL_TYPE_EPOLLOUT
                | WASIX_EPOLL_TYPE_EPOLLERR
                | WASIX_EPOLL_TYPE_EPOLLHUP)
                & (interest | WASIX_EPOLL_TYPE_EPOLLERR | WASIX_EPOLL_TYPE_EPOLLHUP);
        }
    }
    let mut ready = 0;
    if interest & WASIX_EPOLL_TYPE_EPOLLIN != 0 {
        ready |= wasix_epoll_mask_bit(
            p1_descriptor_readiness(caller, fd, P1_EVENTTYPE_FD_READ).await,
            P1_EVENTTYPE_FD_READ,
        );
    }
    if interest & WASIX_EPOLL_TYPE_EPOLLOUT != 0 {
        ready |= wasix_epoll_mask_bit(
            p1_descriptor_readiness(caller, fd, P1_EVENTTYPE_FD_WRITE).await,
            P1_EVENTTYPE_FD_WRITE,
        );
    }
    ready
}

/// Fold one direction's readiness into the epoll bits it implies.
///
/// `Ready` and `Hangup` both raise the direction's bit — an ended stream is
/// reported as readable so the guest performs the read that returns zero.
/// Only a hangup additionally raises `EPOLLHUP`.
pub(super) fn wasix_epoll_mask_bit(readiness: Result<P1Readiness, i32>, event_type: u8) -> u32 {
    let bit = if event_type == P1_EVENTTYPE_FD_WRITE {
        WASIX_EPOLL_TYPE_EPOLLOUT
    } else {
        WASIX_EPOLL_TYPE_EPOLLIN
    };
    match readiness {
        Ok(P1Readiness::Pending) => 0,
        Ok(P1Readiness::Hangup) => bit | WASIX_EPOLL_TYPE_EPOLLHUP,
        Ok(P1Readiness::Ready { .. }) => bit,
        Err(_) => WASIX_EPOLL_TYPE_EPOLLERR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The record `epoll_wait` hands back is WASIX's `epoll_event`: the
    /// event mask, then the user data at its fixed offsets, padding zeroed.
    #[test]
    fn an_epoll_event_is_laid_out_as_wasix_defines_it() {
        let desc = helios_unix::OpenDescription::new();
        let event = EpollInterest {
            fd: 3,
            description: desc.token(),
            events: WASIX_EPOLL_TYPE_EPOLLIN,
            one_shot: false,
            edge_triggered: false,
            data: EpollUserData {
                ptr: 0x1122_3344,
                fd: 7,
                data1: 0x5566_7788,
                data2: 0x99aa_bbcc_ddee_ff00,
            },
        };
        let mut record = [0xa5_u8; WASIX_EPOLL_EVENT_SIZE as usize];
        wasix_encode_epoll_event(&event, &mut record);
        let mut expected = [0_u8; WASIX_EPOLL_EVENT_SIZE as usize];
        expected[0..4].copy_from_slice(&WASIX_EPOLL_TYPE_EPOLLIN.to_le_bytes());
        expected[8..12].copy_from_slice(&0x1122_3344_u32.to_le_bytes());
        expected[12..16].copy_from_slice(&7_u32.to_le_bytes());
        expected[16..20].copy_from_slice(&0x5566_7788_u32.to_le_bytes());
        expected[24..32].copy_from_slice(&0x99aa_bbcc_ddee_ff00_u64.to_le_bytes());
        assert_eq!(record, expected);
    }

    fn socket_mask(readiness: crate::SocketReadiness, event_type: u8) -> u32 {
        wasix_epoll_mask_bit(
            Ok(p1_readiness_from_socket(readiness, event_type)),
            event_type,
        )
    }

    /// A socket holding buffered bytes raises `EPOLLIN`. The old mask keyed
    /// off a non-zero byte count, and the socket probe always answered zero,
    /// so a readable socket never showed up in `epoll_wait`.
    #[test]
    fn epoll_mask_reports_a_socket_with_buffered_data() {
        assert_eq!(
            socket_mask(
                crate::SocketReadiness {
                    readable: true,
                    writable: true,
                    hangup: false,
                    error: false,
                },
                P1_EVENTTYPE_FD_READ,
            ),
            WASIX_EPOLL_TYPE_EPOLLIN
        );
    }

    /// A peer that closed its send side is readable *and* hung up, so the
    /// guest performs the read that returns zero and sees the EOF.
    #[test]
    fn epoll_mask_reports_a_socket_at_end_of_stream() {
        assert_eq!(
            socket_mask(
                crate::SocketReadiness {
                    readable: true,
                    writable: true,
                    hangup: true,
                    error: false,
                },
                P1_EVENTTYPE_FD_READ,
            ),
            WASIX_EPOLL_TYPE_EPOLLIN | WASIX_EPOLL_TYPE_EPOLLHUP
        );
    }

    /// A socket with an empty receive queue contributes no bits at all, so
    /// `epoll_wait` goes on to sleep instead of returning a phantom event.
    #[test]
    fn epoll_mask_ignores_a_socket_that_would_block() {
        assert_eq!(
            socket_mask(
                crate::SocketReadiness {
                    readable: false,
                    writable: true,
                    hangup: false,
                    error: false,
                },
                P1_EVENTTYPE_FD_READ,
            ),
            0
        );
    }

    /// Writability is tracked separately: a socket that cannot send yet must
    /// not raise `EPOLLOUT`.
    #[test]
    fn epoll_mask_tracks_socket_writability() {
        assert_eq!(
            socket_mask(
                crate::SocketReadiness {
                    readable: false,
                    writable: true,
                    hangup: false,
                    error: false,
                },
                P1_EVENTTYPE_FD_WRITE,
            ),
            WASIX_EPOLL_TYPE_EPOLLOUT
        );
        assert_eq!(
            socket_mask(
                crate::SocketReadiness {
                    readable: true,
                    writable: false,
                    hangup: false,
                    error: false,
                },
                P1_EVENTTYPE_FD_WRITE,
            ),
            0
        );
    }

    /// A failed probe surfaces as `EPOLLERR` rather than silent readiness.
    #[test]
    fn epoll_mask_reports_probe_failures() {
        assert_eq!(
            wasix_epoll_mask_bit(Err(p1::errno::BADF), P1_EVENTTYPE_FD_READ),
            WASIX_EPOLL_TYPE_EPOLLERR
        );
    }

    /// Two ready interests whose records run from a present page onto
    /// one swap has taken, with the count slot on page zero.
    fn events_over_an_evicted_page() -> (
        crate::memory::GuestSwap,
        GuestAddress,
        helios_unix::OpenDescription,
        [EpollInterest; 2],
    ) {
        let mut swap = crate::memory::GuestSwap::new(2);
        swap.evict(1);
        let desc = helios_unix::OpenDescription::new();
        let events = GuestAddress::wasm32((TEST_PAGE - WASIX_EPOLL_EVENT_SIZE as usize) as u32);
        let ready = [3, 4].map(|fd| EpollInterest {
            fd,
            description: desc.token(),
            events: WASIX_EPOLL_TYPE_EPOLLIN,
            one_shot: false,
            edge_triggered: false,
            data: EpollUserData {
                ptr: 0x1000 + fd as u32,
                fd: fd as u32,
                data1: 7,
                data2: 0x0102_0304_0506_0708,
            },
        });
        (swap, events, desc, ready)
    }

    /// `epoll_wait`'s records wait for a page that is out, then land as a
    /// present page would have them, the count after them.
    #[test]
    fn epoll_events_land_on_an_evicted_page_once_it_is_back() {
        let (mut swap, events, _desc, ready) = events_over_an_evicted_page();
        let memory = Preview1AsyncMemory::over_swap(&swap);
        let mut write = core::pin::pin!(wasix_write_epoll_events(
            &memory,
            events,
            &ready,
            GuestAddress::wasm32(0),
            2,
        ));
        assert!(poll_once(write.as_mut()).is_none(), "the records wait");
        assert_eq!(swap.queued_faults(), 1, "the page was asked for");

        swap.serve();
        assert_eq!(poll_once(write.as_mut()), Some(Ok(())));
        let size = WASIX_EPOLL_EVENT_SIZE as usize;
        let mut expected = vec![0_u8; 2 * size];
        for (event, record) in ready.iter().zip(expected.chunks_exact_mut(size)) {
            wasix_encode_epoll_event(event, record);
        }
        let start = events.raw() as usize;
        assert!(swap.bytes()[start..start + 2 * size] == expected[..]);
        assert_eq!(swap.bytes()[0..4], 2_u32.to_le_bytes());
    }

    /// The records' page cannot come back, so `epoll_wait` traps.
    #[test]
    fn epoll_events_for_a_lost_page_trap() {
        let (mut swap, events, _desc, ready) = events_over_an_evicted_page();
        swap.fail_reads(1);
        let memory = Preview1AsyncMemory::over_swap(&swap);
        let mut write = core::pin::pin!(wasix_write_epoll_events(
            &memory,
            events,
            &ready,
            GuestAddress::wasm32(0),
            2,
        ));
        assert!(poll_once(write.as_mut()).is_none());
        swap.serve();
        assert_eq!(
            poll_once(write.as_mut()),
            Some(Err(GuestAccessError::Swap(
                crate::memory::SwapFaultError::Backend
            )))
        );
        assert_eq!(swap.bytes()[0..4], [0; 4], "no count was reported");
    }
}
