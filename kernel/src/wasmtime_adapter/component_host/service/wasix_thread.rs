use super::*;

pub(super) async fn wasix_thread_sleep<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    duration: i64,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let Ok(duration) = u64::try_from(duration) else {
        return p1::errno::INVAL;
    };
    if caller.data().has_deliverable_catch() {
        return p1::errno::INTR;
    }
    if duration == 0 {
        return p1::errno::SUCCESS;
    }
    let sleep = caller.data().sleep_for(Duration::from_nanos(duration));
    let signals = caller.data().signals();
    let active_handlers = caller.data().active_signal_handlers;
    let catch_signal = signals.wait_for_catch_signal(active_handlers);
    futures::pin_mut!(sleep);
    futures::pin_mut!(catch_signal);
    core::future::poll_fn(|cx| {
        if catch_signal.as_mut().poll(cx).is_ready() {
            return Poll::Ready(p1::errno::INTR);
        }
        if sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(p1::errno::SUCCESS);
        }
        Poll::Pending
    })
    .await
}

pub(super) fn wasix_thread_id<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    ret_tid: u32,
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
    let thread_id = caller.data().thread_id;
    p1_write_u32(caller, memory, GuestAddress::wasm32(ret_tid), thread_id)
}

pub(super) async fn wasix_thread_spawn_v2<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    args: u32,
    ret_tid: u32,
) -> Result<i32, P1Stop>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let Some(memory) = p1_async_memory(caller) else {
        return Ok(p1::errno::FAULT);
    };
    // The new thread reads its start record itself; here it only has to
    // lie inside linear memory.
    memory.check_bounds(GuestAddress::wasm32(args), WASIX_THREAD_START_SIZE)?;
    if caller.data().imported_memory.is_none() {
        return Ok(p1::errno::NOTSUP);
    }
    let Some(instance_pre) = caller.data().thread_instance_pre.clone() else {
        return Ok(p1::errno::NOTSUP);
    };
    if !instance_pre
        .module()
        .exports()
        .any(|export| export.name() == "wasi_thread_start")
    {
        return Ok(p1::errno::NOTCAPABLE);
    }

    let spawner = caller.data().spawner.clone();
    let threads = caller.data().threads.clone();
    let engine = instance_pre.module().engine().clone();
    // The thread's own mailbox, which the table below holds; every process-wide
    // table (descriptors, cwd, children, signals, threads, InstancePre) is
    // shared with the spawning store.
    let mut store_data = caller.data().spawn_thread_store(WasixSignalState::new());
    // Admitting the thread, telling the guest its id and spawning its
    // task happen in one synchronous step, in the poll that found the
    // `ret_tid` slot present: an admitted thread whose task never started
    // would leave the process's end waiting for an exit nobody publishes,
    // so nothing may await between the admission and the spawn.
    Ok(memory
        .write(GuestAddress::wasm32(ret_tid), 4, move |slot| {
            // The thread joins its process's table before its task exists,
            // so the process's end cannot miss it: an end that came first
            // refuses it here, and one that comes later finds it in the
            // table and ends it, whether or not its task has started.
            let exit = Arc::new(WasixThreadExit::new());
            let tid = match threads
                .admit(store_data.thread_signals.clone(), exit.clone())
                .map_err(thread_admission_errno)
            {
                Ok(tid) => tid,
                Err(errno) => return errno,
            };
            store_data.set_thread_id(tid);
            slot.copy_from_slice(&tid.to_le_bytes());

            let thread_threads = threads.clone();
            let thread_exit = exit.clone();
            if let Err(error) = spawner.try_spawn_detached(async move {
                let code = run_wasix_thread(engine, instance_pre, store_data, tid, args).await;
                // Published only now, with the thread's store, InstancePre,
                // fiber stack and registry handle already dropped inside
                // `run_wasix_thread`; `finish` also removes `tid` from the
                // live table so finished detached threads never accumulate.
                thread_threads.finish(tid, &thread_exit, code);
            }) {
                tracing::warn!(
                    target: "helios_kernel::program",
                    %error,
                    "refused a wasix thread: the executor's instance share is full"
                );
                // The thread never ran. Cancel its admission so `thread_join`
                // sees `ESRCH` rather than an already-ended thread, and
                // publish its end for a process end that already drained the
                // table.
                threads.cancel_admission(tid);
                exit.publish(u32::from(p1::errno::NOMEM as u16));
                return p1::errno::NOMEM;
            }
            p1::errno::SUCCESS
        })
        .await?)
}

/// Runs spawned thread `tid` to its end and returns the status it
/// publishes. A call that ends the process ends it here, while the
/// thread's store still exists, so the thread's end is published only
/// after the process's end is recorded.
pub(super) async fn run_wasix_thread<CpuImpl, Net, StorageImpl, VsockImpl>(
    engine: wasmtime::Engine,
    instance_pre: Arc<
        wasmtime::InstancePre<Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    >,
    store_data: Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>,
    tid: u32,
    args: u32,
) -> u32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let mut store = wasmtime::Store::new(&engine, store_data);
    let interrupts = configure_preview1_program_store(&mut store);
    let end = match call_wasix_thread(&mut store, &interrupts, &instance_pre, tid, args).await {
        Ok(end) => end,
        // A thread that cannot be brought up fails its process, as the
        // same failure bringing up main's image does.
        Err(failure) => WasixThreadCallEnd::Process(WasixProcessEnd::Fail(failure)),
    };
    match end {
        WasixThreadCallEnd::Thread(code) => code,
        WasixThreadCallEnd::Process(end) => {
            // Nobody joins a thread of an ended process; the status is
            // only ever seen by the process's own end.
            let code = match &end {
                WasixProcessEnd::Exit(termination) => match termination {
                    helios_unix::ChildTermination::Exited(code) => *code,
                    helios_unix::ChildTermination::Signaled(sig) => {
                        128u32.saturating_add(u32::from(sig.signal))
                    }
                    helios_unix::ChildTermination::Trapped
                    | helios_unix::ChildTermination::Killed => WasixThreadEnded::EXIT_CODE,
                },
                WasixProcessEnd::Exec(_) => WasixThreadEnded::EXIT_CODE,
                WasixProcessEnd::Fail(failure) => {
                    tracing::error!(tid, %failure, "wasix thread failed; its process fails with it");
                    u32::from(p1::errno::IO as u16)
                }
            };
            store.data().threads.end_from_thread(tid, end);
            code
        }
    }
}

/// Instantiates spawned thread `tid` in `store` from the process's shared
/// `InstancePre` and calls its `wasi_thread_start` through every asyncify
/// unwind and rewind, and says what the call's end ends. Bringing the thread
/// up fails the way bringing main's image up does.
async fn call_wasix_thread<CpuImpl, Net, StorageImpl, VsockImpl>(
    store: &mut wasmtime::Store<Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    interrupts: &StoreInterrupts<CpuImpl>,
    instance_pre: &wasmtime::InstancePre<
        Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>,
    >,
    tid: u32,
    args: u32,
) -> Result<
    WasixThreadCallEnd<Box<WasixExecReplacement<CpuImpl, Net, StorageImpl, VsockImpl>>>,
    ProgramExecError,
>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let turns = store.data().guest_turns();
    let instance = match interrupts
        .drive(turns.drive(instance_pre.instantiate_async(&mut *store)))
        .await
    {
        Ok(instance) => instance,
        Err(error) if WasixThreadEnded::is(&error) => {
            return Ok(WasixThreadCallEnd::Thread(WasixThreadEnded::EXIT_CODE));
        }
        Err(error) => return Err(map_program_runtime_error(error)),
    };
    store.data_mut().guest_instance = Some(instance);
    let start = instance
        .get_typed_func::<(i32, i32), ()>(&mut *store, "wasi_thread_start")
        .map_err(|_| ProgramExecError {
            kind: ProgramExecErrorKind::InvalidBinary,
            detail: ProgramExecErrorDetail::InvalidEntryPoint,
        })?;
    let tid_i32 = i32::try_from(tid).expect("the thread table admits only ids an i32 holds");
    let args_i32 = i32::from_ne_bytes(args.to_ne_bytes());
    let result = loop {
        let turns = store.data().guest_turns();
        let result = interrupts
            .drive(turns.drive(start.call_async(&mut *store, (tid_i32, args_i32))))
            .await;
        if result.is_err() {
            store.data_mut().asyncify.phase = WasixAsyncifyPhase::Idle;
            break result;
        }
        match finish_wasix_guest_call(store, interrupts).await {
            Ok(AsyncifyOutcome::Rewinding) => continue,
            Ok(AsyncifyOutcome::Idle) => break Ok(()),
            Err(AsyncifyError::GuestStop(error)) => break Err(error),
            Err(AsyncifyError::Exec(error)) => return Err(error),
        }
    };
    let requested_exit = store.data_mut().take_requested_exit();
    let exec_replacement = store.data_mut().take_exec_replacement().map(Box::new);
    Ok(wasix_thread_call_end(
        result,
        requested_exit,
        exec_replacement,
    ))
}

/// How a spawned thread's call ends: the thread alone, or its process.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum WasixThreadCallEnd<Image> {
    /// The thread ends alone with this status.
    Thread(u32),
    /// The thread ends its whole process
    /// ([`WasixProcessThreads::end_from_thread`]).
    Process(WasixProcessEnd<Image>),
}

/// What a spawned thread's call that ended in `result` ends, given the
/// status the guest `requested` and the image an exec of its asked for.
///
/// Returning from the start function, `thread_exit`, a signal raised on
/// this thread alone (`thread_signal`) and the end of the thread's
/// process end the thread alone. Every other end ends the whole process
/// exactly as the same end of main's call does
/// (`run_core_module_image`): an exec first, as POSIX `execve` does from
/// any thread; then, through [`preview1_process_end`], `proc_exit`,
/// `proc_raise` and a fatal signal's default action with their status,
/// as POSIX `exit` and a signal do, and a trap or any other failure with
/// the failure main would report, as the default action of `SIGSEGV`
/// and `SIGILL` does.
pub(super) fn wasix_thread_call_end<Image>(
    result: wasmtime::Result<()>,
    requested_exit: Option<u32>,
    exec_replacement: Option<Image>,
) -> WasixThreadCallEnd<Image> {
    let error = match result {
        Ok(()) => return WasixThreadCallEnd::Thread(requested_exit.unwrap_or(0)),
        Err(error) => error,
    };
    if WasixThreadEnded::is(&error) {
        return WasixThreadCallEnd::Thread(WasixThreadEnded::EXIT_CODE);
    }
    if WasixThreadExitRequested::is(&error) {
        let code = requested_exit.expect("thread_exit records its status before it unwinds");
        return WasixThreadCallEnd::Thread(code);
    }
    if let Some(exit) = error.downcast_ref::<WasixThreadSignalExit>() {
        return WasixThreadCallEnd::Thread(exit.exit_code());
    }
    if let Some(image) = exec_replacement {
        return WasixThreadCallEnd::Process(WasixProcessEnd::Exec(image));
    }
    WasixThreadCallEnd::Process(match preview1_process_end(error, requested_exit) {
        Ok(termination) => WasixProcessEnd::Exit(termination),
        Err(failure) => WasixProcessEnd::Fail(failure),
    })
}

pub(super) async fn wasix_thread_join<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    tid: u32,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    if tid == caller.data().thread_id {
        return p1::errno::INVAL;
    }
    let threads = caller.data().threads.clone();
    let exit = match threads.join_target(tid) {
        helios_unix::ThreadJoinTarget::Running(exit) => exit,
        helios_unix::ThreadJoinTarget::AlreadyEnded => return p1::errno::SUCCESS,
        helios_unix::ThreadJoinTarget::Unknown => return p1::errno::SRCH,
    };
    // No borrow of the store and no lock is held across this wait: the
    // exit cell is the thread's own, shared with the table until the thread
    // finishes and removes its entry.
    if exit.code().is_some() {
        return p1::errno::SUCCESS;
    }
    if caller.data().has_deliverable_catch() {
        return p1::errno::INTR;
    }
    let signals = caller.data().signals();
    let active_handlers = caller.data().active_signal_handlers;
    let wait = exit.wait();
    let catch_signal = signals.wait_for_catch_signal(active_handlers);
    futures::pin_mut!(wait);
    futures::pin_mut!(catch_signal);
    let interrupted = core::future::poll_fn(|cx| {
        if wait.as_mut().poll(cx).is_ready() {
            return Poll::Ready(false);
        }
        if catch_signal.as_mut().poll(cx).is_ready() {
            return Poll::Ready(true);
        }
        Poll::Pending
    })
    .await;
    if interrupted {
        return p1::errno::INTR;
    }
    p1::errno::SUCCESS
}

pub(super) fn wasix_thread_parallelism<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    ret_parallelism: u32,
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
    let parallelism = match u32::try_from(caller.data().cpu.processor_count()) {
        Ok(parallelism) => parallelism,
        Err(_) => return p1::errno::OVERFLOW,
    };
    p1_write_u32(
        caller,
        memory,
        GuestAddress::wasm32(ret_parallelism),
        parallelism,
    )
}

pub(super) async fn wasix_thread_signal<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    tid: i32,
    signal: i32,
) -> wasmtime::Result<i32>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    if !(0..=31).contains(&signal) {
        return Ok(p1::errno::INVAL);
    }
    let Ok(tid) = u32::try_from(tid) else {
        return Ok(p1::errno::INVAL);
    };
    if tid == caller.data().thread_id {
        if let Some(signal) = helios_unix::Signal::from_standard(signal as u8) {
            caller.data().thread_signals.raise(signal);
        }
        wasix_deliver_pending_signals(caller).await?;
        return Ok(p1::errno::SUCCESS);
    }
    if tid == 0 {
        if caller.data().thread_signals.thread_ended() {
            return Ok(p1::errno::SRCH);
        }
        if let Some(signal) = helios_unix::Signal::from_standard(signal as u8) {
            caller.data().threads.main_mailbox().raise(signal);
        }
        wasix_deliver_pending_signals(caller).await?;
        return Ok(p1::errno::SUCCESS);
    }
    let Some(mailbox) = caller.data().threads.live_mailbox(tid) else {
        return Ok(p1::errno::SRCH);
    };
    if let Some(signal) = helios_unix::Signal::from_standard(signal as u8) {
        mailbox.raise(signal);
    }
    wasix_deliver_pending_signals(caller).await?;
    Ok(p1::errno::SUCCESS)
}

pub(super) fn wasix_thread_exit<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    code: u32,
) -> wasmtime::Result<()>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    caller.data_mut().request_exit(code);
    Err(wasmtime::Error::new(WasixThreadExitRequested))
}

pub(super) fn wasix_stack_bounds_from_caller<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
) -> Result<(u32, u32, u32), ProgramExecError>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let stack_lower = wasix_global_u32_from_caller(caller, "__data_end")?;
    let stack_upper = wasix_global_u32_from_caller(caller, "__heap_base")?;
    let stack_pointer = wasix_global_u32_from_caller(caller, "__stack_pointer")?;
    Ok((stack_lower, stack_upper, stack_pointer))
}

pub(super) fn wasix_global_u32_from_caller<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    name: &str,
) -> Result<u32, ProgramExecError>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let global = p1_caller_export(caller, name)
        .and_then(|export| export.into_global())
        .ok_or(ProgramExecError {
            kind: ProgramExecErrorKind::InvalidBinary,
            detail: ProgramExecErrorDetail::UnwindExportInvalid,
        })?;
    match global.get(&mut *caller) {
        Val::I32(value) => Ok(value as u32),
        _ => Err(ProgramExecError {
            kind: ProgramExecErrorKind::InvalidBinary,
            detail: ProgramExecErrorDetail::GuestMemoryTypeMismatch,
        }),
    }
}

pub(super) async fn wasix_call_asyncify_start_unwind<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    data: u32,
) -> wasmtime::Result<i32>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let Some(function) =
        p1_caller_export(caller, "asyncify_start_unwind").and_then(|export| export.into_func())
    else {
        return Ok(p1::errno::NOTSUP);
    };
    let Ok(function) = function.typed::<i32, ()>(&mut *caller) else {
        return Ok(p1::errno::NOTSUP);
    };
    function.call_async(&mut *caller, data as i32).await?;
    Ok(p1::errno::SUCCESS)
}

pub(super) async fn wasix_call_asyncify_stop_rewind<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
) -> wasmtime::Result<i32>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let Some(function) =
        p1_caller_export(caller, "asyncify_stop_rewind").and_then(|export| export.into_func())
    else {
        return Ok(p1::errno::NOTSUP);
    };
    let Ok(function) = function.typed::<(), ()>(&mut *caller) else {
        return Ok(p1::errno::NOTSUP);
    };
    function.call_async(&mut *caller, ()).await?;
    Ok(p1::errno::SUCCESS)
}

pub(super) async fn wasix_stack_checkpoint<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    snapshot: u32,
    ret_value: u32,
) -> wasmtime::Result<i32>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let ret_value_address = GuestAddress::wasm32(ret_value);
    if let Some(value) = caller.data().asyncify.rewind_value {
        let stop = wasix_call_asyncify_stop_rewind(caller).await;
        caller.data_mut().asyncify.rewind_value = None;
        if stop? != p1::errno::SUCCESS {
            return p1_finish_errno_call(caller, p1::errno::NOTSUP).await;
        }
        if let Some(errno) = caller.data_mut().asyncify.rewind_failure.take() {
            // The pool could not hold the checkpoint: the call returns
            // the refusal instead of a value that names a checkpoint
            // nobody stored.
            return p1_finish_errno_call(caller, errno).await;
        }
        let Some(memory) = p1_async_memory(caller) else {
            return p1_finish_errno_call(caller, p1::errno::FAULT).await;
        };
        let write = memory
            .write_u64(ret_value_address, value)
            .await
            .map(|()| p1::errno::SUCCESS)
            .map_err(P1Stop::from);
        return p1_finish_async_call(caller, write).await;
    }

    let Some(memory) = p1_async_memory(caller) else {
        return p1_finish_errno_call(caller, p1::errno::FAULT).await;
    };
    let Ok((stack_lower, stack_upper, stack_pointer)) = wasix_stack_bounds_from_caller(caller)
    else {
        return p1_finish_errno_call(caller, p1::errno::NOTSUP).await;
    };
    if stack_lower >= stack_pointer || stack_pointer > stack_upper {
        return p1_finish_errno_call(caller, p1::errno::INVAL).await;
    }
    let unwind_stack_begin = match stack_lower.checked_add(WASIX_ASYNCIFY_DATA_SIZE) {
        Some(begin) if begin <= stack_pointer => begin,
        _ => return p1_finish_errno_call(caller, p1::errno::OVERFLOW).await,
    };
    let stack_lower_address = GuestAddress::wasm32(stack_lower);
    // The window is copied into charged pages before anything is written
    // to the guest or the unwind starts, so a pool that cannot hold it
    // answers `NOMEM` with the phase still `Idle`.
    let memory_stack = match wasix_capture_stack_window(
        caller.data(),
        &memory,
        stack_pointer,
        stack_upper,
    )
    .await
    {
        Ok(pages) => pages,
        Err(stop) => return p1_finish_async_call(caller, Err(stop)).await,
    };
    let setup = async {
        memory
            .write_u32(stack_lower_address, unwind_stack_begin)
            .await?;
        memory
            .write_u32(stack_lower_address.offset(4), stack_pointer)
            .await?;
        memory.write_u64(ret_value_address, 0).await
    }
    .await;
    if let Err(error) = setup {
        return p1_finish_async_call(caller, Err(error.into())).await;
    }
    let status = wasix_call_asyncify_start_unwind(caller, stack_lower).await?;
    if status == p1::errno::SUCCESS {
        caller.data_mut().asyncify.phase = WasixAsyncifyPhase::Capturing {
            snapshot,
            ret_value,
            stack_lower,
            stack_upper,
            unwind_stack_begin,
            memory_stack,
            stack_pointer,
        };
        Ok(p1::errno::SUCCESS)
    } else {
        p1_finish_errno_call(caller, status).await
    }
}

pub(super) async fn wasix_stack_restore<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    snapshot: u32,
    value: u64,
) -> wasmtime::Result<()>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let Some(memory) = p1_async_memory(caller) else {
        return Err(wasmtime::Error::new(ProgramExecError {
            kind: ProgramExecErrorKind::InvalidBinary,
            detail: ProgramExecErrorDetail::GuestMemoryAccessOutOfBounds,
        }));
    };
    let snapshot = GuestAddress::wasm32(snapshot);
    let hash_lower = memory
        .read_u64(snapshot.offset(8))
        .await
        .map_err(wasix_stack_restore_trap)?;
    let hash_upper = memory
        .read_u64(snapshot.offset(16))
        .await
        .map_err(wasix_stack_restore_trap)?;
    let Ok((stack_lower, stack_upper, stack_pointer)) = wasix_stack_bounds_from_caller(caller)
    else {
        return Err(wasmtime::Error::new(ProgramExecError {
            kind: ProgramExecErrorKind::InvalidBinary,
            detail: ProgramExecErrorDetail::StackBoundsInvalid,
        }));
    };
    if stack_lower >= stack_pointer || stack_pointer > stack_upper {
        return Err(wasmtime::Error::new(ProgramExecError {
            kind: ProgramExecErrorKind::InvalidBinary,
            detail: ProgramExecErrorDetail::StackBoundsInvalid,
        }));
    }
    let unwind_stack_begin = stack_lower
        .checked_add(WASIX_ASYNCIFY_DATA_SIZE)
        .ok_or_else(|| {
            wasmtime::Error::new(ProgramExecError {
                kind: ProgramExecErrorKind::InvalidBinary,
                detail: ProgramExecErrorDetail::StackBoundsInvalid,
            })
        })?;
    let stack_lower_address = GuestAddress::wasm32(stack_lower);
    memory
        .write_u32(stack_lower_address, unwind_stack_begin)
        .await
        .map_err(wasix_stack_restore_trap)?;
    memory
        .write_u32(stack_lower_address.offset(4), stack_pointer)
        .await
        .map_err(wasix_stack_restore_trap)?;
    if wasix_call_asyncify_start_unwind(caller, stack_lower).await? != p1::errno::SUCCESS {
        return Err(wasmtime::Error::new(ProgramExecError {
            kind: ProgramExecErrorKind::InvalidBinary,
            detail: ProgramExecErrorDetail::UnwindExportInvalid,
        }));
    }
    caller.data_mut().asyncify.phase = WasixAsyncifyPhase::Restoring {
        hash: (u128::from(hash_upper) << 64) | u128::from(hash_lower),
        value: if value == 0 { 1 } else { value },
        stack_lower,
    };
    Ok(())
}

/// The trap `stack_restore` raises when it cannot reach the guest's
/// snapshot or stack: a range outside linear memory is an invalid binary,
/// and a page that cannot come back from swap is the swap failure.
fn wasix_stack_restore_trap(error: GuestAccessError) -> wasmtime::Error {
    match error {
        GuestAccessError::OutOfBounds => wasmtime::Error::new(ProgramExecError {
            kind: ProgramExecErrorKind::InvalidBinary,
            detail: ProgramExecErrorDetail::GuestMemoryAccessOutOfBounds,
        }),
        GuestAccessError::Swap(error) => wasmtime::Error::new(error),
    }
}

pub(super) async fn wasix_futex_wait<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    futex: u32,
    expected: u32,
    timeout: u32,
    ret_woken: u32,
) -> Result<i32, P1Stop>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let Some(memory) = p1_async_memory(caller) else {
        return Ok(p1::errno::FAULT);
    };
    let timeout =
        wasix_read_optional_timestamp_async(&memory, GuestAddress::wasm32(timeout)).await?;
    let key = caller.data().futex_key(futex);
    let (mut registration, current) =
        wasix_futex_armed_word(&memory, GuestAddress::wasm32(futex), || {
            caller.data().threads.futex().prepare_wait(key)
        })
        .await?;
    if current != expected {
        return Ok(p1::errno::INVAL);
    }

    if !registration.is_released() && caller.data().has_deliverable_catch() {
        return Ok(p1::errno::INTR);
    }

    let interrupted = match timeout {
        Some(0) => false,
        Some(timeout_nanos) => {
            let sleep = caller.data().sleep_for(Duration::from_nanos(timeout_nanos));
            let signals = caller.data().signals();
            let active_handlers = caller.data().active_signal_handlers;
            let catch_signal = signals.wait_for_catch_signal(active_handlers);
            let wake = registration.released();
            futures::pin_mut!(wake);
            futures::pin_mut!(sleep);
            futures::pin_mut!(catch_signal);
            core::future::poll_fn(|cx| {
                if wake.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(false);
                }
                if catch_signal.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(true);
                }
                if sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(false);
                }
                Poll::Pending
            })
            .await
        }
        None => {
            let signals = caller.data().signals();
            let active_handlers = caller.data().active_signal_handlers;
            let catch_signal = signals.wait_for_catch_signal(active_handlers);
            let wake = registration.released();
            futures::pin_mut!(wake);
            futures::pin_mut!(catch_signal);
            core::future::poll_fn(|cx| {
                if wake.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(false);
                }
                if catch_signal.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(true);
                }
                Poll::Pending
            })
            .await
        }
    };
    // A wake that released this wait counted it, so the wait reports it
    // even when the timeout or a caught signal arrived alongside it.
    let woken = registration.is_released();
    drop(registration);
    if interrupted && !woken {
        return Ok(p1::errno::INTR);
    }
    memory
        .write_u8(GuestAddress::wasm32(ret_woken), u8::from(woken))
        .await?;
    Ok(p1::errno::SUCCESS)
}

/// Arms a futex wait with `arm` and reads the guest word at `futex` it
/// waits on, as one synchronous step of the poll that found the word's
/// page present.
///
/// The wait is armed before the word is compared. A futex wake releases
/// the waits queued on the key when it runs and banks nothing, so a wake
/// landing between the comparison and the park is only observed by a wait
/// that was queued first. Arming only once the page is back keeps the
/// window in which a wake releases a wait that may then find the word
/// changed as narrow as it is with every page present, however long the
/// page took to come back.
pub(super) async fn wasix_futex_armed_word<Armed>(
    memory: &Preview1AsyncMemory,
    futex: GuestAddress,
    arm: impl FnOnce() -> Armed,
) -> Result<(Armed, u32), GuestAccessError> {
    memory
        .read(futex, 4, |word| {
            let armed = arm();
            let word = word.try_into().expect("a futex word is four bytes");
            (armed, u32::from_le_bytes(word))
        })
        .await
}

pub(super) fn wasix_futex_wake<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    futex: u32,
    ret_woken: u32,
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
    if p1_try_read_u32(caller, memory, GuestAddress::wasm32(futex)).is_err() {
        return p1::errno::FAULT;
    }
    let key = caller.data().futex_key(futex);
    let woken = caller.data().threads.futex().wake(key, 1) != 0;
    p1_write_wasix_bool(caller, memory, GuestAddress::wasm32(ret_woken), woken)
}

pub(super) fn wasix_futex_wake_all<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    futex: u32,
    ret_woken: u32,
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
    if p1_try_read_u32(caller, memory, GuestAddress::wasm32(futex)).is_err() {
        return p1::errno::FAULT;
    }
    let key = caller.data().futex_key(futex);
    let woken = caller.data().threads.futex().wake_all(key) != 0;
    p1_write_wasix_bool(caller, memory, GuestAddress::wasm32(ret_woken), woken)
}

fn thread_admission_errno(error: helios_unix::ThreadAdmissionError) -> i32 {
    match error {
        helios_unix::ThreadAdmissionError::Ended => p1::errno::AGAIN,
        helios_unix::ThreadAdmissionError::IdOverflow => p1::errno::OVERFLOW,
    }
}

#[cfg(test)]
mod tests {
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;
    use crate::component::GuestTurns;
    use crate::test_support::{ManualClockCpu, TestCpu, TestRuntimeState};
    use crate::wasmtime_adapter::engine::build_component_engine_for_platform;
    use crate::{InstanceActivity, InstanceRegistry};

    /// Counts the wakes a task receives.
    #[derive(Default)]
    struct CountingWaker {
        wakes: AtomicUsize,
    }

    impl CountingWaker {
        fn wakes(&self) -> usize {
            self.wakes.load(Ordering::Acquire)
        }
    }

    impl std::task::Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// The turns of one thread's store: its own mailbox, then its
    /// process's.
    fn thread_turns(
        activity: &InstanceActivity,
        mailbox: &WasixSignalState,
        process: &WasixSignalState,
    ) -> GuestTurns<ManualClockCpu, TestRuntimeState, WasixStoreSignals> {
        GuestTurns::new(
            activity.turns(),
            ManualClockCpu::new(),
            TestRuntimeState::default(),
            WasixStoreSignals::new(mailbox.clone(), process.clone()),
        )
    }

    /// A process that ends with two threads still live, one parked on
    /// its own fiber stack the way `memory.atomic.wait` parks and one
    /// suspended in a host future that never resolves, ends both before
    /// it waits for either, and waits for both. Each thread's turn is
    /// woken by the end and drops its call, which unwinds the fiber; the
    /// fiber stacks, the stores and the registry entry all come back.
    #[test]
    fn a_process_end_stops_every_thread_before_it_waits_and_reclaims_them() {
        let engine = build_component_engine_for_platform(&TestCpu::without_entropy())
            .expect("the component engine builds on the test platform");
        let live_stacks = || {
            engine
                .pooling_allocator_metrics()
                .expect("the component engine uses the pooling allocator")
                .stacks()
        };
        let registry = InstanceRegistry::new();
        let instance = registry.register("threaded", 0);
        let process = WasixSignalState::new();
        let threads = WasixProcessThreads::<()>::new();

        let parked_mailbox = WasixSignalState::new();
        let parked_exit = Arc::new(WasixThreadExit::new());
        let parked_tid = threads
            .admit(parked_mailbox.clone(), parked_exit.clone())
            .expect("a live process admits a thread");
        let parked_activity = InstanceActivity::new(instance.clone(), 0);
        let parked_turns = thread_turns(&parked_activity, &parked_mailbox, &process);
        let mut parked_store = wasmtime::Store::new(&engine, parked_activity);
        let cancelled = Arc::new(AtomicBool::new(false));
        let flag = cancelled.clone();
        let parked = wasmtime::Func::wrap(
            &mut parked_store,
            move |_: wasmtime::Caller<'_, InstanceActivity>| -> wasmtime::Result<()> {
                // SAFETY: this frame runs on the guest call's fiber, holds
                // no store borrow across the block, and the future borrows
                // nothing on the fiber.
                match unsafe { wasmtime::block_on_current_fiber(core::future::pending::<()>()) } {
                    Err(wasmtime::BlockOnCurrentFiberError::Cancelled(_)) => {
                        flag.store(true, Ordering::Release);
                        Err(wasmtime::Error::new(wasmtime::AtomicWaitCancelled))
                    }
                    other => panic!("the parked fiber is only ever cancelled, got {other:?}"),
                }
            },
        );

        let sleeping_mailbox = WasixSignalState::new();
        let sleeping_exit = Arc::new(WasixThreadExit::new());
        let sleeping_tid = threads
            .admit(sleeping_mailbox.clone(), sleeping_exit.clone())
            .expect("a live process admits a thread");
        assert_ne!(parked_tid, sleeping_tid, "thread ids are the process's");
        let sleeping_activity = InstanceActivity::new(instance.clone(), 0);
        let sleeping_turns = thread_turns(&sleeping_activity, &sleeping_mailbox, &process);
        let mut sleeping_store = wasmtime::Store::new(&engine, sleeping_activity);
        let sleeping = wasmtime::Func::wrap_async(
            &mut sleeping_store,
            |_: wasmtime::Caller<'_, InstanceActivity>, (): ()| {
                Box::new(core::future::pending::<()>())
            },
        );

        let parked_wakes = Arc::new(CountingWaker::default());
        let parked_waker = Waker::from(parked_wakes.clone());
        let mut parked_cx = Context::from_waker(&parked_waker);
        let sleeping_wakes = Arc::new(CountingWaker::default());
        let sleeping_waker = Waker::from(sleeping_wakes.clone());
        let mut sleeping_cx = Context::from_waker(&sleeping_waker);
        let end_wakes = Arc::new(CountingWaker::default());
        let end_waker = Waker::from(end_wakes.clone());
        let mut end_cx = Context::from_waker(&end_waker);

        // Boxed, so each call can be dropped before its store, as the
        // thread's task drops them, while the other thread's call lives.
        let mut parked_call =
            Box::pin(parked_turns.drive(parked.call_async(&mut parked_store, &[], &mut [])));
        let mut sleeping_call =
            Box::pin(sleeping_turns.drive(sleeping.call_async(&mut sleeping_store, &[], &mut [])));
        assert!(parked_call.as_mut().poll(&mut parked_cx).is_pending());
        assert!(sleeping_call.as_mut().poll(&mut sleeping_cx).is_pending());
        assert_eq!(live_stacks(), 2, "each live thread holds its fiber stack");

        let mut end = pin!(threads.end());
        assert!(end.as_mut().poll(&mut end_cx).is_pending());
        assert!(
            parked_mailbox.thread_ended() && sleeping_mailbox.thread_ended(),
            "the end reaches every thread before it waits for any"
        );
        assert!(parked_wakes.wakes() >= 1, "the end wakes the parked turn");
        assert!(
            sleeping_wakes.wakes() >= 1,
            "the end wakes the sleeping turn"
        );
        let stray_exit = Arc::new(WasixThreadExit::new());
        assert_eq!(
            threads.admit(WasixSignalState::new(), stray_exit).err(),
            Some(helios_unix::ThreadAdmissionError::Ended),
            "an ended process admits no thread"
        );

        match parked_call.as_mut().poll(&mut parked_cx) {
            Poll::Ready(Err(error)) => assert!(
                WasixThreadEnded::is(&error),
                "the parked call reports its process's end, got {error:#}"
            ),
            other => panic!("the end stops the parked call, got {other:?}"),
        }
        assert!(
            cancelled.load(Ordering::Acquire),
            "the parked frame saw the cancellation and unwound"
        );
        // What the thread's task does once its call has ended: the call
        // and the store go, then the end is published.
        drop(parked_call);
        drop(parked_store);
        parked_exit.publish(WasixThreadEnded::EXIT_CODE);
        assert!(end_wakes.wakes() >= 1, "a thread's end wakes the process's");
        assert!(
            end.as_mut().poll(&mut end_cx).is_pending(),
            "the process's end waits for every thread"
        );

        match sleeping_call.as_mut().poll(&mut sleeping_cx) {
            Poll::Ready(Err(error)) => assert!(
                WasixThreadEnded::is(&error),
                "the sleeping call reports its process's end, got {error:#}"
            ),
            other => panic!("the end stops the sleeping call, got {other:?}"),
        }
        drop(sleeping_call);
        drop(sleeping_store);
        sleeping_exit.publish(WasixThreadEnded::EXIT_CODE);
        assert_eq!(end.as_mut().poll(&mut end_cx), Poll::Ready(()));

        assert_eq!(live_stacks(), 0, "the fiber stacks are back in the pool");
        assert_eq!(
            process.take_pending(),
            None,
            "the process mailbox is untouched"
        );
        drop(instance);
        assert_eq!(registry.snapshot(0), [], "the registry entry is reclaimed");
    }

    /// A thread that ended before its process waits for nothing: the
    /// process's end returns at once, and nothing it ends is woken.
    #[test]
    fn a_process_end_does_not_wait_for_a_thread_that_already_ended() {
        let threads = WasixProcessThreads::<()>::new();
        let mailbox = WasixSignalState::new();
        let exit = Arc::new(WasixThreadExit::new());
        threads
            .admit(mailbox.clone(), exit.clone())
            .expect("a live process admits a thread");
        exit.publish(0);

        let mut end = pin!(threads.end());
        assert_eq!(
            end.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(())
        );
    }

    /// The end of a thread is owed to its store at every turn from then
    /// on, ahead of a pending signal, which it neither takes nor loses.
    #[test]
    fn a_threads_end_is_owed_ahead_of_a_signal_and_stays_owed() {
        let process = WasixSignalState::new();
        let thread = WasixSignalState::new();
        let signals = WasixStoreSignals::new(thread.clone(), process.clone());
        thread.raise(helios_unix::Signal::SIGTERM);
        thread.end_thread();

        for _ in 0..2 {
            let stop = signals.owed_stop().expect("an ended thread owes a stop");
            assert!(WasixThreadEnded::is(&stop));
        }
        assert_eq!(thread.take_pending(), Some(helios_unix::Signal::SIGTERM));
    }

    /// A spawned thread that exits ends its whole process: the status is
    /// recorded, main's call, parked forever on its fiber the way
    /// `memory.atomic.wait` parks, is stopped through main's mailbox and
    /// finds the status, and every other thread is ended in the same
    /// pass, the exiting one excepted. No thread is admitted after, a
    /// second thread's exit does not replace the first, and the process's
    /// end then waits for every thread as it does for main's own end.
    #[test]
    fn a_threads_exit_ends_main_and_every_other_thread_with_its_status() {
        let engine = build_component_engine_for_platform(&TestCpu::without_entropy())
            .expect("the component engine builds on the test platform");
        let registry = InstanceRegistry::new();
        let instance = registry.register("threaded", 0);
        let process = WasixSignalState::new();
        let threads = WasixProcessThreads::<()>::new();

        let exiting_mailbox = WasixSignalState::new();
        let exiting_exit = Arc::new(WasixThreadExit::new());
        let exiting_tid = threads
            .admit(exiting_mailbox.clone(), exiting_exit.clone())
            .expect("a live process admits a thread");
        let other_mailbox = WasixSignalState::new();
        let other_exit = Arc::new(WasixThreadExit::new());
        let other_tid = threads
            .admit(other_mailbox.clone(), other_exit.clone())
            .expect("a live process admits a thread");

        let main_activity = InstanceActivity::new(instance.clone(), 0);
        let main_turns = thread_turns(&main_activity, &threads.main_mailbox(), &process);
        let mut main_store = wasmtime::Store::new(&engine, main_activity);
        let cancelled = Arc::new(AtomicBool::new(false));
        let flag = cancelled.clone();
        let parked = wasmtime::Func::wrap(
            &mut main_store,
            move |_: wasmtime::Caller<'_, InstanceActivity>| -> wasmtime::Result<()> {
                // SAFETY: this frame runs on the guest call's fiber, holds
                // no store borrow across the block, and the future borrows
                // nothing on the fiber.
                match unsafe { wasmtime::block_on_current_fiber(core::future::pending::<()>()) } {
                    Err(wasmtime::BlockOnCurrentFiberError::Cancelled(_)) => {
                        flag.store(true, Ordering::Release);
                        Err(wasmtime::Error::new(wasmtime::AtomicWaitCancelled))
                    }
                    other => panic!("the parked fiber is only ever cancelled, got {other:?}"),
                }
            },
        );
        let main_wakes = Arc::new(CountingWaker::default());
        let main_waker = Waker::from(main_wakes.clone());
        let mut main_cx = Context::from_waker(&main_waker);
        let mut main_call =
            Box::pin(main_turns.drive(parked.call_async(&mut main_store, &[], &mut [])));
        assert!(main_call.as_mut().poll(&mut main_cx).is_pending());

        threads.end_from_thread(
            exiting_tid,
            WasixProcessEnd::Exit(helios_unix::ChildTermination::Exited(7)),
        );
        assert!(
            threads.main_mailbox().thread_ended(),
            "the exit ends main's image"
        );
        assert!(
            other_mailbox.thread_ended(),
            "the exit ends every other thread"
        );
        assert!(
            !exiting_mailbox.thread_ended(),
            "the exiting thread is ending on its own"
        );
        assert!(main_wakes.wakes() >= 1, "the exit wakes main's parked turn");
        assert_eq!(
            threads
                .admit(WasixSignalState::new(), Arc::new(WasixThreadExit::new()))
                .err(),
            Some(helios_unix::ThreadAdmissionError::Ended),
            "an exiting process admits no thread"
        );
        threads.end_from_thread(
            other_tid,
            WasixProcessEnd::Exit(helios_unix::ChildTermination::Exited(3)),
        );

        match main_call.as_mut().poll(&mut main_cx) {
            Poll::Ready(Err(error)) => assert!(
                WasixThreadEnded::is(&error),
                "main's call reports its process's end, got {error:#}"
            ),
            other => panic!("the exit stops main's parked call, got {other:?}"),
        }
        assert!(
            cancelled.load(Ordering::Acquire),
            "main's parked frame saw the cancellation and unwound"
        );
        drop(main_call);
        drop(main_store);
        assert_eq!(
            threads.take_process_end(),
            Some(WasixProcessEnd::Exit(
                helios_unix::ChildTermination::Exited(7)
            )),
            "main takes the first exit's status"
        );
        assert_eq!(threads.take_process_end(), None, "and takes it once");

        let end_wakes = Arc::new(CountingWaker::default());
        let end_waker = Waker::from(end_wakes.clone());
        let mut end_cx = Context::from_waker(&end_waker);
        let mut end = pin!(threads.end());
        assert!(
            end.as_mut().poll(&mut end_cx).is_pending(),
            "the process's end waits for every thread"
        );
        exiting_exit.publish(7);
        other_exit.publish(WasixThreadEnded::EXIT_CODE);
        assert_eq!(end.as_mut().poll(&mut end_cx), Poll::Ready(()));
        assert_eq!(
            process.take_pending(),
            None,
            "the process mailbox is untouched"
        );
    }

    /// A spawned thread's exec hands main the next image: main's image
    /// and every other thread are ended exactly as for an exit, and main
    /// takes the image, which it runs once the process's end has waited
    /// for every thread.
    #[test]
    fn a_threads_exec_hands_main_the_image_and_ends_every_other_thread() {
        let threads = WasixProcessThreads::<&'static str>::new();
        let exec_mailbox = WasixSignalState::new();
        let exec_exit = Arc::new(WasixThreadExit::new());
        let exec_tid = threads
            .admit(exec_mailbox.clone(), exec_exit.clone())
            .expect("a live process admits a thread");
        let other_mailbox = WasixSignalState::new();
        let other_exit = Arc::new(WasixThreadExit::new());
        threads
            .admit(other_mailbox.clone(), other_exit.clone())
            .expect("a live process admits a thread");

        threads.end_from_thread(exec_tid, WasixProcessEnd::Exec("next"));
        assert!(threads.main_mailbox().thread_ended(), "main's image ends");
        assert!(other_mailbox.thread_ended(), "every other thread ends");
        assert!(!exec_mailbox.thread_ended());
        threads.end_from_thread(
            exec_tid,
            WasixProcessEnd::Exit(helios_unix::ChildTermination::Exited(1)),
        );
        assert_eq!(
            threads.take_process_end(),
            Some(WasixProcessEnd::Exec("next")),
            "main takes the image the first end asked for"
        );

        let mut end = pin!(threads.end());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(end.as_mut().poll(&mut cx).is_pending());
        exec_exit.publish(WasixThreadEnded::EXIT_CODE);
        assert!(
            end.as_mut().poll(&mut cx).is_pending(),
            "the image waits for every thread"
        );
        other_exit.publish(WasixThreadEnded::EXIT_CODE);
        assert_eq!(end.as_mut().poll(&mut cx), Poll::Ready(()));
    }

    /// Main's own end comes first: a thread's exit after it is dropped,
    /// and main's status stands.
    #[test]
    fn a_threads_exit_after_mains_end_is_dropped() {
        let threads = WasixProcessThreads::<()>::new();
        let mailbox = WasixSignalState::new();
        let exit = Arc::new(WasixThreadExit::new());
        let tid = threads
            .admit(mailbox.clone(), exit.clone())
            .expect("a live process admits a thread");
        let mut end = pin!(threads.end());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(end.as_mut().poll(&mut cx).is_pending());

        threads.end_from_thread(
            tid,
            WasixProcessEnd::Exit(helios_unix::ChildTermination::Exited(7)),
        );
        assert!(
            !threads.main_mailbox().thread_ended(),
            "main has already ended on its own"
        );
        assert_eq!(threads.take_process_end(), None);
        exit.publish(7);
        assert_eq!(end.as_mut().poll(&mut cx), Poll::Ready(()));
    }

    /// A spawned thread's call ends the thread alone when it returns,
    /// calls `thread_exit`, takes a signal raised on it alone or is ended
    /// with its process, and ends the whole process on an exec,
    /// `proc_exit`, `proc_raise` and a fatal signal, as main would take
    /// the same end.
    #[test]
    fn a_threads_call_end_is_the_threads_or_the_processs() {
        let end = |result: wasmtime::Result<()>, requested| {
            wasix_thread_call_end::<()>(result, requested, None)
        };
        assert_eq!(end(Ok(()), None), WasixThreadCallEnd::Thread(0));
        assert_eq!(
            end(Err(wasmtime::Error::new(WasixThreadEnded)), None),
            WasixThreadCallEnd::Thread(WasixThreadEnded::EXIT_CODE)
        );
        assert_eq!(
            end(Err(wasmtime::Error::new(WasixThreadExitRequested)), Some(5)),
            WasixThreadCallEnd::Thread(5)
        );
        assert_eq!(
            end(
                Err(wasmtime::Error::new(WasixThreadSignalExit { signal: 9 })),
                Some(7)
            ),
            WasixThreadCallEnd::Thread(128 + 9),
            "a signal raised on the thread alone ends the thread alone"
        );
        assert_eq!(
            end(Err(wasmtime::Error::new(Preview1Exit)), Some(7)),
            WasixThreadCallEnd::Process(WasixProcessEnd::Exit(
                helios_unix::ChildTermination::Exited(7)
            )),
            "proc_exit ends the process"
        );
        assert_eq!(
            end(
                Err(wasmtime::Error::new(Preview1SignalExit { signal: 15 })),
                Some(7)
            ),
            WasixThreadCallEnd::Process(WasixProcessEnd::Exit(
                helios_unix::ChildTermination::Signaled(helios_unix::SignalTermination {
                    signal: 15,
                    core_dumped: false,
                })
            )),
            "a fatal signal ends the process with its signal"
        );
        assert_eq!(
            wasix_thread_call_end(Err(wasmtime::Error::new(Preview1Exit)), None, Some("next")),
            WasixThreadCallEnd::Process(WasixProcessEnd::Exec("next")),
            "an exec replaces the process"
        );
    }

    /// A trap or owner kill on a spawned thread ends the whole process
    /// with the termination the same event on main reports, while an OOM
    /// failure fails the process as on main. An exec the thread asked for
    /// before it trapped still replaces the process, as on main.
    #[test]
    fn a_trap_on_a_thread_fails_the_process_as_a_trap_on_main_does() {
        let trap = || wasmtime::Error::new(wasmtime::Trap::UnreachableCodeReached);
        assert_eq!(
            preview1_process_end(trap(), None),
            Ok(helios_unix::ChildTermination::Trapped),
            "a trap on main reports Trapped"
        );
        assert_eq!(
            wasix_thread_call_end::<()>(Err(trap()), None, None),
            WasixThreadCallEnd::Process(WasixProcessEnd::Exit(
                helios_unix::ChildTermination::Trapped
            )),
            "a trap on a thread ends its process as Trapped"
        );

        let oom = || {
            wasmtime::Error::from(crate::InstanceKilled {
                reason: crate::KillReason::OutOfMemory,
            })
        };
        let mains = preview1_process_end(oom(), None)
            .expect_err("an OOM kill on main is the process's failure");
        assert_eq!(mains.kind, ProgramExecErrorKind::OutOfMemory);
        assert_eq!(
            wasix_thread_call_end::<()>(Err(oom()), None, None),
            WasixThreadCallEnd::Process(WasixProcessEnd::Fail(mains)),
            "an OOM kill on a thread fails its process"
        );

        // A trap after the guest asked to exit ends the process with the
        // status it asked for, as on main.
        assert_eq!(
            wasix_thread_call_end::<()>(Err(trap()), Some(4), None),
            WasixThreadCallEnd::Process(WasixProcessEnd::Exit(
                helios_unix::ChildTermination::Exited(4)
            ))
        );
        // An exec comes first, as main's completion takes it first.
        assert_eq!(
            wasix_thread_call_end(Err(trap()), Some(4), Some("next")),
            WasixThreadCallEnd::Process(WasixProcessEnd::Exec("next"))
        );
    }

    /// A thread's failure reaches main the way a thread's exit or exec
    /// does: main is ended, every other thread is ended, and main takes
    /// the failure as its process's end; a later exit or exec from
    /// another thread does not replace it, nor does a failure replace an
    /// earlier exec.
    #[test]
    fn a_threads_failure_ends_main_with_the_failure() {
        let failure = || {
            preview1_process_end(
                wasmtime::Error::from(crate::InstanceKilled {
                    reason: crate::KillReason::OutOfMemory,
                }),
                None,
            )
            .expect_err("an OOM kill is a failure")
        };

        let threads = WasixProcessThreads::<&'static str>::new();
        let failing_tid = threads
            .admit(WasixSignalState::new(), Arc::new(WasixThreadExit::new()))
            .expect("a live process admits a thread");
        let other_mailbox = WasixSignalState::new();
        let other_tid = threads
            .admit(other_mailbox.clone(), Arc::new(WasixThreadExit::new()))
            .expect("a live process admits a thread");
        threads.end_from_thread(failing_tid, WasixProcessEnd::Fail(failure()));
        threads.end_from_thread(
            other_tid,
            WasixProcessEnd::Exit(helios_unix::ChildTermination::Exited(3)),
        );
        threads.end_from_thread(other_tid, WasixProcessEnd::Exec("next"));
        assert!(threads.main_mailbox().thread_ended(), "main is ended");
        assert!(other_mailbox.thread_ended(), "every other thread is ended");
        assert_eq!(
            threads.take_process_end(),
            Some(WasixProcessEnd::Fail(failure())),
            "main takes the thread's failure"
        );

        let threads = WasixProcessThreads::<&'static str>::new();
        let exec_tid = threads
            .admit(WasixSignalState::new(), Arc::new(WasixThreadExit::new()))
            .expect("a live process admits a thread");
        let failing_tid = threads
            .admit(WasixSignalState::new(), Arc::new(WasixThreadExit::new()))
            .expect("a live process admits a thread");
        threads.end_from_thread(exec_tid, WasixProcessEnd::Exec("next"));
        threads.end_from_thread(failing_tid, WasixProcessEnd::Fail(failure()));
        assert_eq!(
            threads.take_process_end(),
            Some(WasixProcessEnd::Exec("next")),
            "an exec recorded first stands against a later failure"
        );
    }

    /// Thread ids fit the `i32` that `wasi_thread_start` takes: the table
    /// refuses the id past `i32::MAX` rather than hand it out.
    #[test]
    fn the_thread_table_hands_out_only_ids_an_i32_holds() {
        let threads = WasixProcessThreads::<()>::starting_at(
            core::num::NonZeroU32::new(i32::MAX as u32).unwrap(),
        );
        let last = threads
            .admit(WasixSignalState::new(), Arc::new(WasixThreadExit::new()))
            .expect("i32::MAX is a thread id");
        assert_eq!(last, i32::MAX as u32);
        assert_eq!(
            threads
                .admit(WasixSignalState::new(), Arc::new(WasixThreadExit::new()))
                .err(),
            Some(helios_unix::ThreadAdmissionError::IdOverflow)
        );
    }

    /// A joiner armed before a thread ends is woken by the end and gets
    /// its status; finishing the thread removes its entry from the live table
    /// while `join_target` still reports `AlreadyEnded`.
    #[test]
    fn a_join_returns_the_status_the_thread_published() {
        let threads = WasixProcessThreads::<()>::new();
        let mailbox = WasixSignalState::new();
        let exit = Arc::new(WasixThreadExit::new());
        let tid = threads
            .admit(mailbox, exit.clone())
            .expect("a live process admits a thread");
        let joined = threads.exit_of(tid).expect("a live thread can be joined");
        assert!(threads.live_mailbox(tid).is_some());

        let wakes = Arc::new(CountingWaker::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        let mut join = pin!(joined.wait());
        assert!(join.as_mut().poll(&mut cx).is_pending());
        threads.finish(tid, &exit, 3);
        assert!(wakes.wakes() >= 1, "the end wakes the joiner");
        assert_eq!(join.as_mut().poll(&mut cx), Poll::Ready(3));
        assert!(
            threads.live_mailbox(tid).is_none(),
            "an ended thread takes no signal"
        );
        assert!(threads.exit_of(tid).is_none());
        assert!(matches!(
            threads.join_target(tid),
            helios_unix::ThreadJoinTarget::AlreadyEnded
        ));
    }

    /// A futex word on the second page of a two-page memory, which swap
    /// has taken.
    fn futex_word_over_an_evicted_page(word: u32) -> (crate::memory::GuestSwap, GuestAddress) {
        let mut swap = crate::memory::GuestSwap::new(2);
        swap.bytes_mut()[TEST_PAGE + 16..TEST_PAGE + 20].copy_from_slice(&word.to_le_bytes());
        swap.evict(1);
        (swap, GuestAddress::wasm32((TEST_PAGE + 16) as u32))
    }

    /// `futex_wait` over a word whose page is out waits for the page and
    /// arms its wait only in the poll that compares the word, so the arm
    /// and the compare stay one step however long the page took: a
    /// wake-all broadcast while the page was out is not a wake of this
    /// wait, and one after the compare is.
    #[test]
    fn a_futex_wait_on_an_evicted_word_arms_and_compares_once_it_is_back() {
        let (mut swap, futex) = futex_word_over_an_evicted_page(0x5eed);
        let memory = Preview1AsyncMemory::over_swap(&swap);
        let notify = crate::Notify::new();
        let armed = AtomicUsize::new(0);
        let mut compare = pin!(wasix_futex_armed_word(&memory, futex, || {
            armed.fetch_add(1, Ordering::AcqRel);
            notify.waiter()
        }));
        assert!(poll_once(compare.as_mut()).is_none(), "the compare waits");
        assert_eq!(armed.load(Ordering::Acquire), 0, "nothing is armed yet");
        assert_eq!(swap.queued_faults(), 1, "the page was asked for");
        notify.notify_all();

        swap.serve();
        let (mut wake, word) = poll_once(compare.as_mut())
            .expect("the page is back")
            .expect("the word is in bounds");
        assert_eq!(word, 0x5eed);
        assert_eq!(armed.load(Ordering::Acquire), 1);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            notify.poll_notified(&mut cx, &mut wake).is_pending(),
            "a broadcast before the arm is not a wake of this wait"
        );
        notify.notify_all();
        assert!(notify.poll_notified(&mut cx, &mut wake).is_ready());
    }

    /// The word's page cannot come back, so `futex_wait` traps, and no
    /// wait was ever armed for it.
    #[test]
    fn a_futex_wait_on_a_lost_word_traps_without_arming() {
        let (mut swap, futex) = futex_word_over_an_evicted_page(1);
        swap.fail_reads(1);
        let memory = Preview1AsyncMemory::over_swap(&swap);
        let armed = AtomicBool::new(false);
        let mut compare = pin!(wasix_futex_armed_word(&memory, futex, || {
            armed.store(true, Ordering::Release);
        }));
        assert!(poll_once(compare.as_mut()).is_none());
        swap.serve();
        let stop = P1Stop::from(
            poll_once(compare.as_mut())
                .expect("the compare ends")
                .expect_err("the page is gone"),
        );
        assert_eq!(stop, P1Stop::Trap(crate::memory::SwapFaultError::Backend));
        assert!(p1_reply(Err(stop)).is_err(), "the guest traps");
        assert!(
            !armed.load(Ordering::Acquire),
            "no wait was armed over a word that never came back"
        );
    }
}
