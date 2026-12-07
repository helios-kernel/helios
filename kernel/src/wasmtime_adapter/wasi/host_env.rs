use super::*;
use crate::{ComponentHostNetwork, RandomBytesLimitSetting};

/// Builds the list a `wasi:random` call returns, `len` bytes long, and is the
/// only place a guest-chosen random length becomes an allocation.
///
/// Requests above `limit` (read from [`RandomBytesLimitSetting`]) trap the
/// calling instance with [`WasiAdapterTrap::RandomBytesLimitExceeded`] before
/// any allocation or fill runs. Within the limit, the buffer is reserved
/// fallibly: a length the kernel heap cannot serve traps with
/// [`WasiAdapterTrap::RandomBytesUnavailable`] instead of reaching the
/// infallible allocator, whose failure is a kernel panic. `fill` runs once, on
/// the whole buffer, only after the reservation succeeded.
pub(crate) fn random_bytes(len: u64, limit: u64, fill: impl FnOnce(&mut [u8])) -> Result<Vec<u8>> {
    if len > limit {
        return Err(wasmtime::Error::new(
            WasiAdapterTrap::RandomBytesLimitExceeded { len, limit },
        ));
    }
    let size = usize::try_from(len)
        .map_err(|_| wasmtime::Error::new(WasiAdapterTrap::RandomLengthOverflow))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size)
        .map_err(|_| wasmtime::Error::new(WasiAdapterTrap::RandomBytesUnavailable { len }))?;
    bytes.resize(size, 0_u8);
    fill(&mut bytes);
    Ok(bytes)
}

pub struct TerminalInput;
pub struct TerminalOutput;
impl<CpuImpl, Net, StorageImpl, VsockImpl> wasi::clocks::monotonic_clock::Host
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn now(&mut self) -> Result<wasi::clocks::monotonic_clock::Mark> {
        Ok(self.now_nanos())
    }

    fn get_resolution(&mut self) -> Result<wasi::clocks::types::Duration> {
        Ok(1)
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, U> wasi::clocks::monotonic_clock::HostWithStore<U>
    for HasSelf<StoreData<CpuImpl, Net, StorageImpl, VsockImpl>>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    async fn wait_until(
        accessor: &Accessor<U, Self>,
        when: wasi::clocks::monotonic_clock::Mark,
    ) -> Result<()> {
        let pending = accessor.with(|mut access| {
            let store = access.get();
            if store.now_nanos() >= when {
                return None;
            }
            Some((
                store.timer(),
                store.cpu.clone(),
                store.runtime_state.clone(),
            ))
        });
        if let Some((timer, cpu, runtime_state)) = pending {
            crate::exec::box_outlined(|| {
                crate::wait_until_runtime_deadline(timer, cpu, runtime_state, when)
            })
            .await;
        }
        Ok(())
    }

    async fn wait_for(
        accessor: &Accessor<U, Self>,
        duration: wasi::clocks::types::Duration,
    ) -> Result<()> {
        if duration == 0 {
            return Ok(());
        }
        let (deadline, timer, cpu, runtime_state) = accessor.with(|mut access| {
            let store = access.get();
            let deadline = store.now_nanos().saturating_add(duration);
            (
                deadline,
                store.timer(),
                store.cpu.clone(),
                store.runtime_state.clone(),
            )
        });
        crate::exec::box_outlined(|| {
            crate::wait_until_runtime_deadline(timer, cpu, runtime_state, deadline)
        })
        .await;
        Ok(())
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> wasi::clocks::system_clock::Host
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn now(&mut self) -> Result<wasi::clocks::system_clock::Instant> {
        Ok(system_time_from_nanos(self.system_time_nanos()))
    }

    fn get_resolution(&mut self) -> Result<wasi::clocks::types::Duration> {
        Ok(1)
    }
}

/// The timezone Helios reports through `wasi:clocks/timezone`.
///
/// Helios keeps wall-clock time in UTC and carries no timezone database, so
/// the configured zone is UTC with a constant zero offset at every instant.
/// `UTC` is a valid IANA Time Zone Database identifier, so guests take their
/// normal timezone-aware path instead of the "no timezone available"
/// fallback.
pub(super) struct HostTimezone;

impl HostTimezone {
    const IANA_ID: &'static str = "UTC";

    pub(super) fn iana_id() -> Option<String> {
        Some(Self::IANA_ID.to_owned())
    }

    pub(super) fn utc_offset_nanos(_when: wasi::clocks::timezone::Instant) -> Option<i64> {
        Some(0)
    }

    pub(super) fn debug_string() -> String {
        Self::IANA_ID.to_owned()
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> wasi::clocks::timezone::Host
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn iana_id(&mut self) -> Result<Option<String>> {
        Ok(HostTimezone::iana_id())
    }

    fn utc_offset(&mut self, when: wasi::clocks::timezone::Instant) -> Result<Option<i64>> {
        Ok(HostTimezone::utc_offset_nanos(when))
    }

    fn to_debug_string(&mut self) -> Result<String> {
        Ok(HostTimezone::debug_string())
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> wasi::cli::environment::Host
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn get_arguments(&mut self) -> Result<Vec<String>> {
        Ok(self.arguments().to_vec())
    }

    fn get_environment(&mut self) -> Result<Vec<(String, String)>> {
        Ok(self.environment().to_vec())
    }

    fn get_initial_cwd(&mut self) -> Result<Option<String>> {
        Ok(self
            .process_authority()
            .cwd()
            .map(|cwd| cwd.guest_name().to_owned()))
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> wasi::cli::exit::Host
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn exit(&mut self, status: core::result::Result<(), ()>) -> Result<()> {
        let code = match status {
            Ok(()) => 0,
            Err(()) => 1,
        };
        self.request_exit(code);
        Err(wasmtime::Error::new(Preview3GuestExit::new(u32::from(
            code,
        ))))
    }

    fn exit_with_code(&mut self, status_code: u8) -> Result<()> {
        self.request_exit(status_code);
        Err(wasmtime::Error::new(Preview3GuestExit::new(u32::from(
            status_code,
        ))))
    }
}

fn cli_error_from_fs(error: fs_types::ErrorCode) -> cli_types::ErrorCode {
    match error {
        fs_types::ErrorCode::IllegalByteSequence => cli_types::ErrorCode::IllegalByteSequence,
        _ => cli_types::ErrorCode::Io,
    }
}

fn write_cli_output_via_stream<U, CpuImpl, Net, StorageImpl, VsockImpl>(
    mut access: Access<'_, U, HasSelf<StoreData<CpuImpl, Net, StorageImpl, VsockImpl>>>,
    mut data: StreamReader<u8>,
    stream: OutputStreamKind,
) -> Result<FutureReader<core::result::Result<(), cli_types::ErrorCode>>>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    if let ComponentOutputRoute::File(file) = access.get().output_mode().route(stream) {
        let payer = access.get().instance().storage_payer();
        let runtime_state = access.get().runtime_state.clone();
        let cpu = access.get().cpu.clone();
        let requester = access.get().instance().id();
        let resolved = file
            .open()
            .node()
            .grant()
            .and_then(|grant| write_stream_target(access.get().filesystem(), grant));
        let getter = access.getter();
        return match resolved {
            Ok(held) => {
                let (tx, rx) = oneshot::channel();
                data.pipe(
                    &mut access,
                    file_stdio_write_consumer(getter, file, held, payer, tx),
                )?;
                FutureReader::new(&mut access, async move {
                    let outcome = rx.await.unwrap_or(Ok(()));
                    if matches!(outcome, Err(fs_types::ErrorCode::InsufficientMemory)) {
                        crate::wasmtime_adapter::store::request_oom_kill(
                            &runtime_state,
                            &runtime_state.instance_registry(),
                            &cpu,
                            requester,
                            crate::MemoryPool::User,
                            helios_hal::pmm::PhysFrame::SIZE,
                        );
                    }
                    Ok::<_, wasmtime::Error>(outcome.map_err(cli_error_from_fs))
                })
            }
            Err(error) => {
                data.close(&mut access)?;
                let cli_error = cli_error_from_fs(error);
                FutureReader::new(&mut access, async move {
                    Ok::<_, wasmtime::Error>(Err(cli_error))
                })
            }
        };
    }

    let (tx, rx) = oneshot::channel();
    let getter = access.getter();
    data.pipe(&mut access, SerialStreamConsumer::new(getter, tx, stream))?;
    FutureReader::new(&mut access, async move {
        match rx.await {
            Ok(result) => Ok::<_, wasmtime::Error>(result),
            Err(_) => Ok::<_, wasmtime::Error>(Ok::<(), cli_types::ErrorCode>(())),
        }
    })
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> wasi::cli::stdin::Host
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, U> wasi::cli::stdin::HostWithStore<U>
    for HasSelf<StoreData<CpuImpl, Net, StorageImpl, VsockImpl>>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn read_via_stream(
        mut access: Access<'_, U, Self>,
    ) -> Result<(
        StreamReader<u8>,
        FutureReader<core::result::Result<(), cli_types::ErrorCode>>,
    )> {
        use crate::ComponentInputRoute;
        // For spawn-mode programs, drain the parent-provided stdin reader
        // one chunk at a time. For file-backed stdin, read sequentially
        // through the shared open file description. For Serial/Closed routes,
        // hand back an immediately empty stream (serial stdin is polled
        // through the dedicated `helios:system/serial` interface instead).
        match access.get().output_mode().stdin_route() {
            ComponentInputRoute::Child(reader) => {
                let stream = StreamReader::new(&mut access, ChannelStreamProducer::new(reader))?;
                let future = FutureReader::new(&mut access, async {
                    Ok::<_, wasmtime::Error>(Ok::<(), cli_types::ErrorCode>(()))
                })?;
                Ok((stream, future))
            }
            ComponentInputRoute::File(open) => {
                let resolved = open
                    .node()
                    .grant()
                    .and_then(|grant| read_stream_target(access.get().filesystem(), grant));
                match resolved {
                    Ok(held) => {
                        let (tx, rx) = oneshot::channel();
                        let stream = StreamReader::new(
                            &mut access,
                            file_stdio_read_producer(open, held, GUEST_IO_CHUNK_BYTES, tx),
                        )?;
                        let future = FutureReader::new(&mut access, async move {
                            let outcome = rx.await.unwrap_or(Ok(())).map_err(cli_error_from_fs);
                            Ok::<_, wasmtime::Error>(outcome)
                        })?;
                        Ok((stream, future))
                    }
                    Err(error) => {
                        let stream = StreamReader::new(&mut access, Vec::<u8>::new())?;
                        let cli_error = cli_error_from_fs(error);
                        let future = FutureReader::new(&mut access, async move {
                            Ok::<_, wasmtime::Error>(Err(cli_error))
                        })?;
                        Ok((stream, future))
                    }
                }
            }
            ComponentInputRoute::Serial | ComponentInputRoute::Closed => {
                let stream = StreamReader::new(&mut access, Vec::<u8>::new())?;
                let future = FutureReader::new(&mut access, async {
                    Ok::<_, wasmtime::Error>(Ok::<(), cli_types::ErrorCode>(()))
                })?;
                Ok((stream, future))
            }
        }
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> wasi::cli::stdout::Host
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, U> wasi::cli::stdout::HostWithStore<U>
    for HasSelf<StoreData<CpuImpl, Net, StorageImpl, VsockImpl>>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn write_via_stream(
        access: Access<'_, U, Self>,
        data: StreamReader<u8>,
    ) -> Result<FutureReader<core::result::Result<(), cli_types::ErrorCode>>> {
        write_cli_output_via_stream(access, data, OutputStreamKind::Stdout)
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> wasi::cli::stderr::Host
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, U> wasi::cli::stderr::HostWithStore<U>
    for HasSelf<StoreData<CpuImpl, Net, StorageImpl, VsockImpl>>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn write_via_stream(
        access: Access<'_, U, Self>,
        data: StreamReader<u8>,
    ) -> Result<FutureReader<core::result::Result<(), cli_types::ErrorCode>>> {
        write_cli_output_via_stream(access, data, OutputStreamKind::Stderr)
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> wasi::cli::terminal_input::Host
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
}
impl<CpuImpl, Net, StorageImpl, VsockImpl> wasi::cli::terminal_input::HostTerminalInput
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn drop(&mut self, resource: Resource<TerminalInput>) -> Result<()> {
        self.table.delete(resource)?;
        Ok(())
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> wasi::cli::terminal_output::Host
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
}
impl<CpuImpl, Net, StorageImpl, VsockImpl> wasi::cli::terminal_output::HostTerminalOutput
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn drop(&mut self, resource: Resource<TerminalOutput>) -> Result<()> {
        self.table.delete(resource)?;
        Ok(())
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> wasi::cli::terminal_stdin::Host
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn get_terminal_stdin(&mut self) -> Result<Option<Resource<TerminalInput>>> {
        if !stdin_is_terminal(self.output_mode()) {
            return Ok(None);
        }
        Ok(Some(self.table.push(TerminalInput)?))
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> wasi::cli::terminal_stdout::Host
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn get_terminal_stdout(&mut self) -> Result<Option<Resource<TerminalOutput>>> {
        if !output_is_terminal(self.output_mode(), ComponentOutputStreamKind::Stdout) {
            return Ok(None);
        }
        Ok(Some(self.table.push(TerminalOutput)?))
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> wasi::cli::terminal_stderr::Host
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn get_terminal_stderr(&mut self) -> Result<Option<Resource<TerminalOutput>>> {
        if !output_is_terminal(self.output_mode(), ComponentOutputStreamKind::Stderr) {
            return Ok(None);
        }
        Ok(Some(self.table.push(TerminalOutput)?))
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> wasi::random::random::Host
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn get_random_bytes(&mut self, len: u64) -> Result<Vec<u8>> {
        let limit = self
            .runtime_state
            .settings()
            .get::<RandomBytesLimitSetting>();
        random_bytes(len, limit, |bytes| self.fill_secure_random(bytes))
    }

    fn get_random_u64(&mut self) -> Result<u64> {
        Ok(self.secure_random_u64())
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> wasi::random::insecure::Host
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn get_insecure_random_bytes(&mut self, len: u64) -> Result<Vec<u8>> {
        let limit = self
            .runtime_state
            .settings()
            .get::<RandomBytesLimitSetting>();
        random_bytes(len, limit, |bytes| self.fill_insecure_random(bytes))
    }

    fn get_insecure_random_u64(&mut self) -> Result<u64> {
        Ok(self.insecure_random_u64())
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> wasi::random::insecure_seed::Host
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn get_insecure_seed(&mut self) -> Result<(u64, u64)> {
        Ok(self.insecure_seed())
    }
}

pub(super) fn system_time_from_nanos(nanos: u64) -> wasi::clocks::system_clock::Instant {
    let seconds = nanos / 1_000_000_000;
    let nanoseconds = (nanos % 1_000_000_000) as u32;
    wasi::clocks::system_clock::Instant {
        seconds: seconds
            .try_into()
            .expect("debugger wall clock exceeded wasi system clock range"),
        nanoseconds,
    }
}

pub(super) fn p3_new_timestamp_nanos(
    timestamp: fs_types::NewTimestamp,
    now_nanos: u64,
) -> core::result::Result<Option<u64>, fs_types::ErrorCode> {
    match timestamp {
        fs_types::NewTimestamp::NoChange => Ok(None),
        fs_types::NewTimestamp::Now => Ok(Some(now_nanos)),
        fs_types::NewTimestamp::Timestamp(instant) => {
            if instant.seconds < 0 {
                return Err(fs_types::ErrorCode::Invalid);
            }
            let seconds: u64 = instant
                .seconds
                .try_into()
                .map_err(|_| fs_types::ErrorCode::Overflow)?;
            let nanos = seconds
                .checked_mul(1_000_000_000)
                .and_then(|value| value.checked_add(u64::from(instant.nanoseconds)))
                .ok_or(fs_types::ErrorCode::Overflow)?;
            Ok(Some(nanos))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{HostTimezone, wasi};

    #[test]
    fn host_timezone_reports_utc_with_a_zero_offset() {
        assert_eq!(HostTimezone::iana_id().as_deref(), Some("UTC"));
        assert_eq!(HostTimezone::debug_string(), "UTC");
        for seconds in [i64::MIN, -1, 0, 1, i64::MAX] {
            let when = wasi::clocks::timezone::Instant {
                seconds,
                nanoseconds: 500_000_000,
            };
            assert_eq!(
                HostTimezone::utc_offset_nanos(when),
                Some(0),
                "UTC offset must stay zero at every instant"
            );
        }
    }
}
