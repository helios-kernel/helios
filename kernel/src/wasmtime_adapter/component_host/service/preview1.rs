use super::*;

pub(super) struct Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl = crate::NoVsock>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    pub(super) cpu: CpuImpl,
    pub(super) timer: crate::Timer<CpuImpl>,
    pub(super) spawner: crate::InstanceSpawner<CpuImpl>,
    pub(super) runtime_state: HostRuntimeState<CpuImpl, Net, StorageImpl, VsockImpl>,
    /// The interrupt routes of the engine this store runs on, which its
    /// threads' stores register with too.
    pub(super) interrupts: Arc<GuestInterrupts>,
    activity: crate::InstanceActivity,
    pub(super) identity: helios_unix::ProcessIdentity,
    pub(super) parent_instance_id: Option<crate::InstanceId>,
    pub(super) filesystem: Namespace<StorageImpl>,
    pub(super) clock:
        crate::KernelClock<CpuImpl, HostRuntimeState<CpuImpl, Net, StorageImpl, VsockImpl>>,
    pub(super) wall_clock_cap: Option<crate::SetWallClockCap>,
    /// The process's working directory, shared by every store of the process.
    pub(super) cwd: SharedCwd,
    pub(super) arguments: Vec<String>,
    pub(super) environment: Vec<(String, String)>,
    pub(super) output_mode: OutputMode,
    pub(super) read_serial: crate::SerialReader,
    pub(super) serial_read_buffer: Vec<u8>,
    pub(super) write_serial: crate::DebugSerialWriter,
    pub(super) imported_memory: Option<SharedMemory>,
    pub(super) current_core_module: Option<Arc<WasmtimeCompiledCoreModule>>,
    /// The process's pre-linked core-module template, built once per process
    /// with its host imports and shared linear memory bound so every spawned
    /// thread instantiates directly from it.
    pub(super) thread_instance_pre: Option<Arc<wasmtime::InstancePre<Self>>>,
    pub(super) guest_instance: Option<wasmtime::Instance>,
    #[cfg(test)]
    pub(super) test_exports: Vec<(Arc<str>, wasmtime::Extern)>,
    pub(super) wasix_abi: bool,
    pub(super) entropy: crate::EntropyPool,
    pub(super) authority: ProcessAuthority,
    pub(super) tty_state: WasixTtyState,
    pub(super) process_signals: WasixProcessSignals,
    pub(super) active_signal_handlers: helios_unix::SignalSet,
    pub(super) signal_state: WasixSignalState,
    /// Signals raised on this store's thread alone (`thread_signal`),
    /// and the end of its process. Main's is its process table's
    /// [`WasixProcessThreads::main_mailbox`].
    pub(super) thread_signals: WasixSignalState,
    /// The `proc_raise_interval` timer this store asked for, if any.
    ///
    /// A repeating interval sleeps between raises, so nothing but its
    /// owner can end it. The store is that owner: dropping this handle
    /// cancels the task and returns its block to the executor's
    /// instance share, so the timer cannot outlive the instance that
    /// asked for it (#132).
    pub(super) signal_interval: Option<crate::JoinHandle<()>>,
    pub(super) signal_dispositions: Vec<WasixSignalDisposition>,
    /// The process's descriptor table, shared by every store of the process.
    pub(super) descriptors: SharedDescriptorTable<Net, VsockImpl>,
    pub(super) asyncify: WasixAsyncifyState<Net, VsockImpl>,
    /// The process's child table, shared by every store of the process.
    pub(super) children: WasixChildren,
    pub(super) thread_id: u32,
    /// The threads of this store's process, shared by every store of it.
    pub(super) threads: WasixImageThreads<CpuImpl, Net, StorageImpl, VsockImpl>,
    pub(super) requested_exit: Option<u32>,
    pub(super) exec_replacement: Option<WasixExecReplacement<CpuImpl, Net, StorageImpl, VsockImpl>>,
    pub(super) default_linux_image: Option<crate::DefaultLinuxImage<StorageImpl>>,
}

pub(super) struct Preview1ProgramStoreInit<CpuImpl, Net, StorageImpl, VsockImpl = crate::NoVsock>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    pub(super) cpu: CpuImpl,
    pub(super) timer: crate::Timer<CpuImpl>,
    pub(super) spawner: crate::InstanceSpawner<CpuImpl>,
    pub(super) runtime_state: HostRuntimeState<CpuImpl, Net, StorageImpl, VsockImpl>,
    pub(super) interrupts: Arc<GuestInterrupts>,
    pub(super) instance: crate::RegisteredInstance,
    pub(super) parent_instance_id: Option<crate::InstanceId>,
    pub(super) arguments: Vec<String>,
    pub(super) environment: Vec<(String, String)>,
    pub(super) authority: ProcessAuthority,
    pub(super) output_mode: OutputMode,
    pub(super) read_serial: crate::SerialReader,
    pub(super) write_serial: crate::DebugSerialWriter,
    pub(super) imported_memory: Option<SharedMemory>,
    pub(super) filesystem: Option<Namespace<StorageImpl>>,
    pub(super) descriptors: DescriptorOrigin<Net, VsockImpl>,
    pub(super) signal_state: WasixSignalState,
    pub(super) thread_signals: WasixSignalState,
    pub(super) signal_dispositions: Vec<WasixSignalDisposition>,
    pub(super) current_core_module: Option<Arc<WasmtimeCompiledCoreModule>>,
    pub(super) wasix_abi: bool,
    pub(super) threads: WasixImageThreads<CpuImpl, Net, StorageImpl, VsockImpl>,
}

impl<CpuImpl, Net, StorageImpl, VsockImpl>
    Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    pub(super) fn new(
        init: Preview1ProgramStoreInit<CpuImpl, Net, StorageImpl, VsockImpl>,
    ) -> Self {
        let Preview1ProgramStoreInit {
            cpu,
            timer,
            spawner,
            runtime_state,
            interrupts,
            instance,
            parent_instance_id,
            arguments,
            environment,
            authority,
            output_mode,
            read_serial,
            write_serial,
            imported_memory,
            filesystem,
            descriptors,
            signal_state,
            thread_signals,
            signal_dispositions,
            current_core_module,
            wasix_abi,
            threads,
        } = init;
        let filesystem = filesystem.unwrap_or_else(|| runtime_state.root_namespace().descend());
        let identity = helios_unix::ProcessIdentity::new(
            core::num::NonZeroU64::new(instance.id().raw()).expect("live instance ID is nonzero"),
        );
        let entropy = crate::EntropyPool::derive(runtime_state.root_entropy(), instance.id().raw());
        let descriptors = SharedDescriptorTable::new(process_descriptors(
            descriptors,
            &authority,
            runtime_state.settings(),
            Vec::new(),
        ));
        let clock = crate::KernelClock::new(cpu.clone(), runtime_state.clone());
        let wall_clock_cap = authority.derive_set_wall_clock_cap().ok();
        let cwd = SharedCwd::new(preview1_cwd_from_authority(&authority));
        let tty_state = WasixTtyState::from_authority(&authority);
        let process_signals = WasixProcessSignals::from_dispositions(&signal_dispositions);
        Self {
            cpu,
            timer,
            spawner,
            runtime_state,
            interrupts,
            activity: crate::InstanceActivity::new(
                instance,
                crate::store_kernel_heap_bytes(size_of::<Self>()),
            ),
            identity,
            parent_instance_id,
            filesystem,
            clock,
            wall_clock_cap,
            cwd,
            arguments,
            environment,
            output_mode,
            read_serial,
            serial_read_buffer: Vec::new(),
            write_serial,
            imported_memory,
            current_core_module,
            thread_instance_pre: None,
            guest_instance: None,
            #[cfg(test)]
            test_exports: Vec::new(),
            wasix_abi,
            entropy,
            authority,
            tty_state,
            process_signals,
            active_signal_handlers: helios_unix::SignalSet::EMPTY,
            signal_state,
            thread_signals,
            signal_interval: None,
            signal_dispositions,
            descriptors,
            asyncify: WasixAsyncifyState::new(),
            children: WasixChildren::new(),
            thread_id: 0,
            threads,
            requested_exit: None,
            exec_replacement: None,
            default_linux_image: None,
        }
    }

    pub(super) fn with_default_linux_image(
        mut self,
        image: Option<crate::DefaultLinuxImage<StorageImpl>>,
    ) -> Self {
        self.default_linux_image = image;
        self
    }

    pub(super) fn with_inherited_sockets(self, sockets: Vec<UnixSocket<Net, VsockImpl>>) -> Self {
        if !sockets.is_empty() {
            self.descriptors
                .with_mut(|table| install_preview1_inherited_sockets(table, sockets));
        }
        self
    }

    /// Builds a sibling thread's store within the same WASIX process.
    ///
    /// Process-owned tables (`descriptors`, `cwd`, `children`, `threads`,
    /// `process_signals`, `signal_state`, `imported_memory`, and
    /// `thread_instance_pre`) are shared by reference with the spawning store
    /// rather than copied, while per-thread execution state (`thread_signals`,
    /// `asyncify`, `guest_instance`, `active_signal_handlers`,
    /// `requested_exit`, `exec_replacement`) starts fresh for the new thread.
    pub(super) fn spawn_thread_store(&self, thread_signals: WasixSignalState) -> Self {
        let authority = self.effective_authority();
        let wall_clock_cap = authority.derive_set_wall_clock_cap().ok();
        let instance = self.instance().clone();
        let entropy =
            crate::EntropyPool::derive(self.runtime_state.root_entropy(), instance.id().raw());
        Self {
            cpu: self.cpu.clone(),
            timer: self.timer.clone(),
            spawner: self.spawner.clone(),
            runtime_state: self.runtime_state.clone(),
            interrupts: self.interrupts.clone(),
            activity: crate::InstanceActivity::new(
                instance,
                crate::store_kernel_heap_bytes(size_of::<Self>()),
            ),
            identity: self.identity,
            parent_instance_id: self.parent_instance_id,
            filesystem: self.filesystem.clone(),
            clock: crate::KernelClock::new(self.cpu.clone(), self.runtime_state.clone()),
            wall_clock_cap,
            cwd: self.cwd.clone(),
            arguments: self.arguments.clone(),
            environment: self.environment.clone(),
            output_mode: self.output_mode.clone(),
            read_serial: self.read_serial,
            serial_read_buffer: Vec::new(),
            write_serial: self.write_serial,
            imported_memory: self.imported_memory.clone(),
            current_core_module: self.current_core_module.clone(),
            thread_instance_pre: self.thread_instance_pre.clone(),
            guest_instance: None,
            #[cfg(test)]
            test_exports: Vec::new(),
            wasix_abi: self.wasix_abi,
            entropy,
            authority,
            tty_state: self.tty_state,
            process_signals: self.process_signals.clone(),
            active_signal_handlers: helios_unix::SignalSet::EMPTY,
            signal_state: self.signal_state.clone(),
            thread_signals,
            signal_interval: None,
            signal_dispositions: self.signal_dispositions.clone(),
            descriptors: self.descriptors.clone(),
            asyncify: WasixAsyncifyState::new(),
            children: self.children.clone(),
            thread_id: 0,
            threads: self.threads.clone(),
            requested_exit: None,
            exec_replacement: None,
            default_linux_image: self.default_linux_image.clone(),
        }
    }

    /// Returns this store's [`ProcessAuthority`] synchronized with the
    /// process's current shared working directory so `fork`, `spawn`, `exec`,
    /// and `proc_snapshot` from any thread inherit the latest `chdir`.
    pub(super) fn effective_authority(&self) -> ProcessAuthority {
        let mut authority = self.authority.clone();
        if let Some(cwd) = self.cwd.get()
            && let Ok(cap) = authority.derive_directory_cap(
                &cwd.descriptor.path,
                &cwd.guest_name,
                descriptor_flags_to_directory_authority(cwd.descriptor.flags),
            )
        {
            authority.chdir(cap);
        }
        authority
    }

    pub(super) fn now_nanos(&self) -> u64 {
        self.runtime_state.uptime_nanos(self.cpu.now().ticks())
    }

    pub(super) fn system_time_nanos(&self) -> u64 {
        self.clock.system_time_nanos()
    }

    pub(super) fn timer(&self) -> crate::Timer<CpuImpl> {
        self.timer.clone()
    }

    pub(super) fn sleep_for(&self, duration: Duration) -> crate::Sleep<CpuImpl> {
        self.timer.sleep_for(duration)
    }

    pub(super) fn futex_key(&self, address: u32) -> helios_unix::FutexKey {
        helios_unix::FutexKey::new(
            helios_unix::ProcessMemoryIdentity::new(self.instance().id().raw()),
            GuestAddress::wasm32(address),
        )
    }

    #[cfg(test)]
    pub(super) fn define_test_export(&mut self, name: &str, export: wasmtime::Extern) {
        if let Some((_, slot)) = self
            .test_exports
            .iter_mut()
            .find(|(existing, _)| existing.as_ref() == name)
        {
            *slot = export;
            return;
        }
        self.test_exports.push((Arc::from(name), export));
    }

    pub(super) fn set_system_time_nanos(&mut self, nanos: u64) -> i32 {
        let Some(cap) = &self.wall_clock_cap else {
            return p1::errno::NOTCAPABLE;
        };
        self.clock.set_system_time_nanos(cap, nanos);
        p1::errno::SUCCESS
    }

    pub(super) fn require_tty_control(&self) -> i32 {
        self.authority
            .derive_tty_control_cap()
            .map_or(p1::errno::NOTCAPABLE, |_| p1::errno::SUCCESS)
    }

    pub(super) fn require_signal_authority(&self) -> i32 {
        self.authority
            .derive_signal_authority()
            .map_or(p1::errno::NOTCAPABLE, |_| p1::errno::SUCCESS)
    }

    pub(super) fn require_dns_authority(&self) -> i32 {
        self.authority
            .derive_dns_cap()
            .map_or(p1::errno::NOTCAPABLE, |_| p1::errno::SUCCESS)
    }

    pub(super) fn require_tcp_authority(&self) -> i32 {
        self.authority
            .derive_tcp_cap()
            .map_or(p1::errno::NOTCAPABLE, |_| p1::errno::SUCCESS)
    }

    pub(super) fn require_udp_authority(&self) -> i32 {
        self.authority
            .derive_udp_cap()
            .map_or(p1::errno::NOTCAPABLE, |_| p1::errno::SUCCESS)
    }

    pub(super) fn require_socket_authority(&self, authority: WasixSocketAuthority) -> i32 {
        match authority {
            WasixSocketAuthority::LocalOnly => p1::errno::SUCCESS,
            WasixSocketAuthority::Tcp => self.require_tcp_authority(),
            WasixSocketAuthority::Udp => self.require_udp_authority(),
        }
    }

    pub(super) fn require_multicast_authority(&self) -> i32 {
        self.authority
            .derive_multicast_cap()
            .map_or(p1::errno::NOTCAPABLE, |_| p1::errno::SUCCESS)
    }

    pub(super) fn require_hardlink_authority(&self) -> i32 {
        if self.authority.derive_link_source_cap().is_err()
            || self.authority.derive_link_target_directory_cap().is_err()
        {
            return p1::errno::NOTCAPABLE;
        }
        p1::errno::SUCCESS
    }

    pub(super) fn require_symlink_create_authority(&self) -> i32 {
        self.authority
            .derive_symlink_create_cap()
            .map_or(p1::errno::NOTCAPABLE, |_| p1::errno::SUCCESS)
    }

    pub(super) fn require_symlink_read_authority(&self) -> i32 {
        self.authority
            .derive_symlink_read_cap()
            .map_or(p1::errno::NOTCAPABLE, |_| p1::errno::SUCCESS)
    }

    pub(super) fn require_socket_bind_authority(
        &self,
        authority: WasixSocketAuthority,
        local_port: u16,
    ) -> i32 {
        let base = match authority {
            WasixSocketAuthority::LocalOnly => return p1::errno::SUCCESS,
            WasixSocketAuthority::Tcp => crate::NetworkAuthorityRights::TCP,
            WasixSocketAuthority::Udp => crate::NetworkAuthorityRights::UDP,
        };
        if self
            .authority
            .network_rights()
            .contains(base.bind_rights(local_port))
        {
            p1::errno::SUCCESS
        } else {
            p1::errno::NOTCAPABLE
        }
    }

    pub(super) fn require_spawn_authority(&self) -> Result<SpawnAuthority, i32> {
        self.authority
            .derive_spawn_authority()
            .map_err(|_| p1::errno::NOTCAPABLE)
    }

    pub(super) fn require_exec_authority(&self) -> Result<ExecAuthority, i32> {
        self.authority
            .derive_exec_authority()
            .map_err(|_| p1::errno::NOTCAPABLE)
    }

    pub(super) fn require_fork_authority(&self) -> i32 {
        self.authority
            .derive_fork_authority()
            .map_or(p1::errno::NOTCAPABLE, |_| p1::errno::SUCCESS)
    }

    pub(super) fn require_join_authority(&self) -> i32 {
        self.authority
            .derive_join_authority()
            .map_or(p1::errno::NOTCAPABLE, |_| p1::errno::SUCCESS)
    }

    pub(super) fn request_exit(&mut self, code: u32) {
        self.requested_exit = Some(code);
    }

    pub(super) fn request_exec_replacement(
        &mut self,
        replacement: WasixExecReplacement<CpuImpl, Net, StorageImpl, VsockImpl>,
    ) {
        self.exec_replacement = Some(replacement);
    }

    pub(super) fn take_exec_replacement(
        &mut self,
    ) -> Option<WasixExecReplacement<CpuImpl, Net, StorageImpl, VsockImpl>> {
        self.exec_replacement.take()
    }

    pub(super) fn set_thread_id(&mut self, thread_id: u32) {
        self.thread_id = thread_id;
    }

    pub(super) fn take_requested_exit(&mut self) -> Option<u32> {
        self.requested_exit.take()
    }

    /// How the process ends once this store's call ended in `error`: the
    /// signal that ended it, otherwise the status the guest asked for,
    /// otherwise the failure the error is ([`preview1_process_end`]).
    pub(super) fn take_process_end(
        &mut self,
        error: wasmtime::Error,
    ) -> Result<helios_unix::ChildTermination, ProgramExecError> {
        preview1_process_end(error, self.requested_exit.take())
    }

    pub(super) fn exec_context(&self) -> ProgramExecContext<CpuImpl, Net, StorageImpl, VsockImpl> {
        ProgramExecContext {
            cpu: self.cpu.clone(),
            timer: self.timer.clone(),
            // A child instance is funded from its own share; what the
            // launch path takes from the parent is the processor.
            spawner: self.spawner.launch_spawner().clone(),
            runtime_state: self.runtime_state.clone(),
            instance_registry: self.runtime_state.instance_registry(),
            parent_instance_id: Some(self.instance().id()),
            read_serial: self.read_serial,
            write_serial: self.write_serial,
        }
    }

    pub(super) fn instance(&self) -> &crate::RegisteredInstance {
        self.activity.instance()
    }

    /// The user pool, installed during boot before any program runs (or the
    /// shared test pool in unit tests that do not boot a machine).
    pub(super) fn user_pool() -> &'static crate::UserMemoryPool {
        crate::vfs::default_memory_storage_pool()
    }

    /// Asks the shared OOM path to cover `requested_bytes` of user memory
    /// for this instance, which is never its own victim.
    pub(super) fn request_user_memory_oom_kill(&self, requested_bytes: u64) {
        crate::wasmtime_adapter::store::request_oom_kill(
            &self.runtime_state,
            &self.runtime_state.instance_registry(),
            &self.cpu,
            self.instance().id(),
            crate::MemoryPool::User,
            usize::try_from(requested_bytes).unwrap_or(usize::MAX),
        );
    }

    /// The handle the code driving this store accounts its processor
    /// turns through. Taken before the store is borrowed for the call;
    /// see [`crate::component::GuestTurns::drive`].
    pub(super) fn guest_turns(
        &self,
    ) -> crate::component::GuestTurns<
        CpuImpl,
        HostRuntimeState<CpuImpl, Net, StorageImpl, VsockImpl>,
        WasixStoreSignals,
    > {
        crate::component::GuestTurns::new(
            self.activity.turns(),
            self.cpu.clone(),
            self.runtime_state.clone(),
            self.signals(),
        )
    }

    /// The signals this store answers to: its own thread's, ahead of its
    /// process's, resolved through the process image's shared dispositions.
    pub(super) fn signals(&self) -> WasixStoreSignals {
        WasixStoreSignals::with_dispositions(
            self.thread_signals.clone(),
            self.signal_state.clone(),
            self.process_signals.clone(),
        )
    }

    pub(super) fn has_deliverable_catch(&self) -> bool {
        self.asyncify.is_idle()
            && self
                .signals()
                .has_deliverable_catch(self.active_signal_handlers)
    }

    /// The interrupt callback for this store: where the end of the
    /// thread's process, a pending WASIX signal and a condemnation reach
    /// a running guest, and where the end of a time slice makes it yield.
    ///
    /// Ending a thread, raising a signal and condemning an instance all
    /// interrupt every store of the instance, so a guest that is running
    /// meets this at its next function entry or loop header. One
    /// suspended in a host call meets none of them here: the turn driving
    /// the store is woken and ends the call, and a call that returns to
    /// the host first meets them where it completes (see
    /// [`crate::component::TurnEpilogue::take_stop`]). The thread's end
    /// comes first, then a signal, then a kill.
    pub(super) fn on_interrupt(&mut self) -> wasmtime::Result<wasmtime::InterruptAction> {
        if let Some(stop) = self.signals().owed_stop() {
            return Err(stop);
        }
        crate::wasmtime_adapter::preemption::kill_or_yield(self.activity.pending_kill())
    }

    /// Deliver stdout/stderr bytes to a kernel-served sink, or hand
    /// back the bounded child channel the caller has to push through.
    ///
    /// The split exists because the store is not `Sync`: holding `&self`
    /// across an `.await` would make every host-call future non-`Send`.
    /// Callers take the returned writer — a cheap handle clone — and then
    /// await or `try_write` it outside this borrow, and for a local sink
    /// they offer whatever it could not take again after a yield.
    pub(super) fn route_output(
        &self,
        stream: crate::ComponentOutputStreamKind,
        bytes: &[u8],
    ) -> RoutedOutput {
        if bytes.is_empty() {
            return RoutedOutput::Local(0);
        }
        match self.output_mode.sink(stream, self.instance().id()) {
            crate::ComponentOutputSink::Local(local) => RoutedOutput::Local(local.write(
                &self.cpu,
                &self.runtime_state,
                self.write_serial,
                bytes,
            )),
            crate::ComponentOutputSink::Child(writer) => RoutedOutput::Child(writer.clone()),
            crate::ComponentOutputSink::File(_) => {
                debug_assert!(
                    false,
                    "preview1 processes hold files in their descriptor table, not output_mode"
                );
                tracing::error!("preview1 write_output_bytes reached a file-backed output sink");
                RoutedOutput::Local(0)
            }
        }
    }

    pub(super) fn stdin_route(&self) -> crate::ComponentInputRoute {
        self.output_mode.stdin_route()
    }

    pub(super) fn output_route(&self, stream: crate::ComponentOutputStreamKind) -> OutputRoute {
        self.output_mode.route(stream)
    }

    pub(super) fn fork_output_mode(&self) -> OutputMode {
        OutputMode::RoutedChild {
            stdin: self.stdin_route(),
            stdout: self.output_route(crate::ComponentOutputStreamKind::Stdout),
            stderr: self.output_route(crate::ComponentOutputStreamKind::Stderr),
        }
    }

    pub(super) fn insert_child(
        &mut self,
        pid: u32,
        signal_state: WasixSignalState,
        exit: WasixChildExit,
    ) {
        self.children.insert(pid, signal_state, exit);
    }

    /// Returns child `pid`'s signal mailbox if it is still running, recording
    /// any already-arrived completion in place without reaping it.
    pub(super) fn live_child_signal_target(&mut self, pid: u32) -> Option<WasixSignalState> {
        let filesystem = &mut self.filesystem;
        self.children
            .poll_signal_target(pid, |layer| filesystem.adopt_root_layer(layer))
    }

    /// Non-blocking [`WasixChildren::try_join`] on this process's shared child
    /// table, adopting any filesystem layer an observed exit hands back.
    pub(super) fn try_child_join(&mut self, pid: Option<u32>) -> Poll<Option<WasixJoinedChild>> {
        let filesystem = &mut self.filesystem;
        self.children
            .try_join(pid, |layer| filesystem.adopt_root_layer(layer))
    }

    /// [`WasixChildren::poll_join`] on this process's shared child table, with
    /// each filesystem layer an exit hands back adopted into this store's
    /// namespace.
    pub(super) fn poll_child_join(
        &mut self,
        pid: Option<u32>,
        cx: &mut Context<'_>,
        wait: &mut crate::NotifyWaiter,
    ) -> Poll<Option<WasixJoinedChild>> {
        let filesystem = &mut self.filesystem;
        self.children
            .poll_join(pid, cx, wait, |layer| filesystem.adopt_root_layer(layer))
    }

    pub(super) async fn read_stdin(&mut self, fd: i32, max_bytes: u32) -> Bytes {
        if max_bytes == 0 {
            return Bytes::new();
        }
        let carried = self.descriptors.with_mut(|descriptors| {
            let Some(Preview1Descriptor::Stdin { carry }) = descriptors.get_mut(fd) else {
                return None;
            };
            if !carry.is_empty() {
                Some(Some(take_preview1_carry(carry, max_bytes as usize)))
            } else {
                Some(None)
            }
        });
        let Some(carried) = carried else {
            return Bytes::new();
        };
        if let Some(bytes) = carried {
            return bytes;
        }
        match self.output_mode.stdin_route() {
            crate::ComponentInputRoute::Serial => loop {
                let wait = self.write_serial.wait_for_debug_serial_input();
                (self.read_serial)(&mut self.serial_read_buffer, max_bytes);
                if !self.serial_read_buffer.is_empty() {
                    let bytes = Bytes::copy_from_slice(&self.serial_read_buffer);
                    return self.descriptors.with_mut(|descriptors| {
                        let Some(Preview1Descriptor::Stdin { carry }) = descriptors.get_mut(fd)
                        else {
                            return Bytes::new();
                        };
                        *carry = bytes;
                        take_preview1_carry(carry, max_bytes as usize)
                    });
                }
                wait.await;
            },
            crate::ComponentInputRoute::Closed => Bytes::new(),
            crate::ComponentInputRoute::File(_) => {
                debug_assert!(
                    false,
                    "preview1 processes hold files in their descriptor table, not output_mode"
                );
                tracing::error!("preview1 read_stdin reached a file-backed input route");
                Bytes::new()
            }
            crate::ComponentInputRoute::Child(stdin_rx) => stdin_rx
                .read_limit(max_bytes as usize)
                .await
                .unwrap_or_default(),
        }
    }

    /// Probe stdin for `poll_oneoff`/`epoll_wait` without blocking.
    ///
    /// Serial-backed stdin waits on the console's receive signal, so the
    /// probe pulls whatever the console already has into the descriptor's
    /// carry; a later `fd_read` drains that carry, so nothing is lost. A
    /// child's stdin is a byte channel that answers directly, and trace/closed
    /// input never delivers input at all.
    pub(super) fn probe_stdin(&mut self, fd: i32) -> P1Readiness {
        let initial = self
            .descriptors
            .with(|descriptors| match descriptors.get(fd) {
                Some(Preview1Descriptor::Stdin { carry }) if !carry.is_empty() => {
                    Some(P1Readiness::Ready {
                        bytes: carry.len() as u64,
                    })
                }
                Some(Preview1Descriptor::Stdin { .. }) => None,
                _ => Some(P1Readiness::Pending),
            });
        if let Some(readiness) = initial {
            return readiness;
        }
        // Resolve the mode to a plain value first so the console read below
        // does not overlap the borrow of `output_mode`.
        let channel_readable = match self.output_mode.stdin_route() {
            crate::ComponentInputRoute::Serial => None,
            crate::ComponentInputRoute::Closed => return P1Readiness::Hangup,
            crate::ComponentInputRoute::File(_) => {
                debug_assert!(
                    false,
                    "preview1 processes hold files in their descriptor table, not output_mode"
                );
                tracing::error!("preview1 probe_stdin reached a file-backed input route");
                return P1Readiness::Hangup;
            }
            crate::ComponentInputRoute::Child(stdin_rx) => Some(stdin_rx.is_readable()),
        };
        if let Some(readable) = channel_readable {
            return if readable {
                P1Readiness::Ready { bytes: 1 }
            } else {
                P1Readiness::Pending
            };
        }

        (self.read_serial)(&mut self.serial_read_buffer, P1_STDIN_PROBE_CAPACITY);
        if self.serial_read_buffer.is_empty() {
            return P1Readiness::Pending;
        }
        let bytes = Bytes::copy_from_slice(&self.serial_read_buffer);
        let len = bytes.len() as u64;
        self.descriptors.with_mut(|descriptors| {
            let Some(Preview1Descriptor::Stdin { carry }) = descriptors.get_mut(fd) else {
                return P1Readiness::Pending;
            };
            *carry = bytes;
            P1Readiness::Ready { bytes: len }
        })
    }

    pub(super) async fn recv_socket_pair(
        &mut self,
        fd: i32,
        max_bytes: usize,
        nonblocking: bool,
        peek: bool,
    ) -> Result<Bytes, i32> {
        let socket = self
            .descriptors
            .with(|descriptors| match descriptors.get(fd) {
                Some(Preview1Descriptor::Socket(socket)) if socket.is_pair() => Ok(socket.clone()),
                Some(Preview1Descriptor::Socket(_)) => Err(p1::errno::INVAL),
                Some(_) => Err(p1::errno::NOTSOCK),
                None => Err(p1::errno::BADF),
            })?;
        socket
            .recv_pair(max_bytes, nonblocking, peek)
            .await
            .map_err(|error| match error {
                helios_unix::PairRecvError::NotPair => p1::errno::INVAL,
                helios_unix::PairRecvError::WouldBlock => p1::errno::AGAIN,
            })
    }

    pub(super) fn getcwd(&self) -> Result<String, i32> {
        self.cwd.with(|cwd| {
            cwd.as_ref()
                .map(|cwd| cwd.guest_name.clone())
                .ok_or(p1::errno::NOTCAPABLE)
        })
    }

    pub(super) async fn chdir(&mut self, path: &str) -> i32 {
        let cwd = match self.resolve_cwd_target(path).await {
            Ok(cwd) => cwd,
            Err(errno) => return errno,
        };
        let cap = match self.derive_cwd_cap(&cwd) {
            Ok(cap) => cap,
            Err(_) => return p1::errno::NOTCAPABLE,
        };
        self.authority.chdir(cap);
        self.cwd.set(Some(cwd));
        p1::errno::SUCCESS
    }

    pub(super) fn derive_cwd_cap(
        &self,
        cwd: &Preview1Cwd,
    ) -> Result<crate::DirectoryCap, crate::ProcessAuthorityError> {
        self.authority.derive_directory_cap(
            &cwd.descriptor.path,
            &cwd.guest_name,
            descriptor_flags_to_directory_authority(cwd.descriptor.flags),
        )
    }

    pub(super) async fn resolve_cwd_target(&self, path: &str) -> Result<Preview1Cwd, i32> {
        let (guest_name, base, suffix) = if path.starts_with('/') {
            let guest_name =
                crate::resolve_absolute_path(path).map_err(p1_errno_from_component_path)?;
            let (base, suffix) = self.resolve_absolute_guest_base(&guest_name)?;
            (guest_name, base, suffix)
        } else {
            let cwd = self.cwd.get().ok_or(p1::errno::NOTCAPABLE)?;
            let guest_name = crate::resolve_child_path(&cwd.guest_name, path)
                .map_err(p1_errno_from_component_path)?;
            (guest_name, cwd.descriptor, path.to_owned())
        };
        let source_path =
            crate::resolve_child_path(&base.path, &suffix).map_err(p1_errno_from_component_path)?;
        let flags = base.flags;

        if !flags.contains(FsDescriptorFlags::READ) {
            return Err(p1::errno::NOTCAPABLE);
        }
        // chdir follows a symbolic link to the directory it names, inside
        // the directory the path was resolved against.
        let metadata = wasi_fs::stat_path(
            &self.filesystem,
            &source_path,
            crate::Follow::Within(&base.path),
        )
        .await
        .map_err(p1_errno_from_fs)?;
        if metadata.kind != helios_hal::fs::NodeKind::Directory {
            return Err(p1::errno::NOTDIR);
        }
        Ok(Preview1Cwd {
            guest_name,
            descriptor: FsDescriptor {
                path: source_path,
                kind: FsNodeKind::Directory,
                flags,
                identity: None,
                mount: None,
                open: None,
                drm: crate::vfs::DrmAttachment::NONE,
                close_watch: None,
            },
        })
    }

    pub(super) fn resolve_absolute_guest_path(
        &self,
        guest_name: &str,
    ) -> Result<(String, FsDescriptorFlags), i32> {
        let (descriptor, suffix) = self.resolve_absolute_guest_base(guest_name)?;
        let source_path = if suffix.is_empty() {
            descriptor.path.clone()
        } else {
            crate::resolve_child_path(&descriptor.path, &suffix)
                .map_err(p1_errno_from_component_path)?
        };
        Ok((source_path, descriptor.flags))
    }

    pub(super) fn resolve_absolute_guest_base(
        &self,
        guest_name: &str,
    ) -> Result<(FsDescriptor, String), i32> {
        let mut best: Option<(String, FsDescriptor)> = self.descriptors.with(|descriptors| {
            let mut best: Option<(&str, &FsDescriptor)> = None;
            for entry in &descriptors.entries {
                let Some(entry) = entry else {
                    continue;
                };
                let Preview1Descriptor::Preopen {
                    guest_name: preopen_guest,
                    descriptor,
                } = &entry.descriptor
                else {
                    continue;
                };
                if !guest_path_is_within_preopen(guest_name, preopen_guest) {
                    continue;
                }
                if best.is_none_or(|(best_guest, _)| preopen_guest.len() > best_guest.len()) {
                    best = Some((preopen_guest.as_str(), descriptor));
                }
            }
            best.map(|(preopen_guest, descriptor)| (preopen_guest.to_owned(), descriptor.clone()))
        });

        if let Some(cwd) = self.cwd.get()
            && guest_path_is_within_preopen(guest_name, &cwd.guest_name)
            && best
                .as_ref()
                .is_none_or(|(best_guest, _)| cwd.guest_name.len() > best_guest.len())
        {
            best = Some((cwd.guest_name, cwd.descriptor));
        }

        let Some((preopen_guest, descriptor)) = best else {
            return Err(p1::errno::NOTCAPABLE);
        };
        let suffix = guest_path_suffix(guest_name, &preopen_guest);
        Ok((descriptor, suffix.to_owned()))
    }

    /// The descriptor `wasix-libc` (`<fcntl.h>`) passes for `AT_FDCWD`.
    pub(super) const WASIX_AT_FDCWD: i32 = -2;

    pub(super) fn resolve_wasix_path_base(
        &self,
        fd: i32,
        path: &str,
    ) -> Result<(FsDescriptor, String), i32> {
        if path.starts_with('/') {
            let guest_name =
                crate::resolve_absolute_path(path).map_err(p1_errno_from_component_path)?;
            return self.resolve_absolute_guest_base(&guest_name);
        }
        if fd == Self::WASIX_AT_FDCWD {
            let cwd = self.cwd.get().ok_or(p1::errno::BADF)?;
            return Ok((cwd.descriptor, path.to_owned()));
        }
        let base = self
            .descriptors
            .with(|descriptors| match descriptors.get(fd) {
                None => Err(p1::errno::BADF),
                descriptor => p1_directory_descriptor(descriptor)
                    .ok_or(p1::errno::NOTDIR)
                    .cloned(),
            })?;
        Ok((base, path.to_owned()))
    }

    pub(super) fn resolve_preview1_path_base(
        &self,
        fd: i32,
        path: &str,
    ) -> Result<(FsDescriptor, String), i32> {
        if self.wasix_abi {
            return self.resolve_wasix_path_base(fd, path);
        }
        let base = self
            .descriptors
            .with(|descriptors| p1_directory_descriptor(descriptors.get(fd)).cloned())
            .ok_or(p1::errno::BADF)?;
        Ok((base, path.to_owned()))
    }

    pub(super) fn resolve_preview1_path(
        &self,
        fd: i32,
        path: &str,
    ) -> Result<(FsDescriptor, String, String), i32> {
        let (base, path) = self.resolve_preview1_path_base(fd, path)?;
        let absolute =
            crate::resolve_child_path(&base.path, &path).map_err(p1_errno_from_component_path)?;
        Ok((base, path, absolute))
    }

    pub(super) fn resolve_preview1_open_base(
        &self,
        fd: i32,
        path: &str,
    ) -> Result<(FsDescriptor, String), i32> {
        if self.wasix_abi {
            return self.resolve_wasix_path_base(fd, path);
        }
        let base = self
            .descriptors
            .with(|descriptors| match descriptors.get(fd) {
                None => Err(p1::errno::BADF),
                descriptor => p1_directory_descriptor(descriptor)
                    .ok_or(p1::errno::NOTDIR)
                    .cloned(),
            })?;
        Ok((base, path.to_owned()))
    }

    pub(super) async fn stat_preview1_path(
        &self,
        fd: i32,
        flags: u32,
        path: &str,
    ) -> Result<(crate::ObjectIdentity, fs_types::DescriptorStat), i32> {
        let (base, path, absolute) = self.resolve_preview1_path(fd, path)?;
        if absolute == WASIX_NULL_DEVICE_PATH {
            return Ok((p1_null_device_identity(), p1_null_device_stat()));
        }
        let granted = p1_grant(&base)?;
        let metadata = wasi_fs::stat_at(&self.filesystem, granted, p1_path_flags(flags), &path)
            .await
            .map_err(p1_errno_from_fs)?;
        Ok((
            crate::object_identity(&metadata),
            wasi_fs::descriptor_stat(&metadata),
        ))
    }

    pub(super) async fn set_preview1_path_times(
        &self,
        fd: i32,
        path_flags: fs_types::PathFlags,
        path: &str,
        atim: u64,
        mtim: u64,
        fstflags: u16,
    ) -> i32 {
        let (base, path, _) = match self.resolve_preview1_path(fd, path) {
            Ok(resolved) => resolved,
            Err(errno) => return errno,
        };
        let granted = match p1_grant(&base) {
            Ok(granted) => granted,
            Err(errno) => return errno,
        };
        let now_nanos = self.system_time_nanos();
        let access = p1_timestamp_from_fstflags(
            fstflags,
            P1_FSTFLAG_ATIM,
            P1_FSTFLAG_ATIM_NOW,
            atim,
            now_nanos,
        );
        let modified = p1_timestamp_from_fstflags(
            fstflags,
            P1_FSTFLAG_MTIM,
            P1_FSTFLAG_MTIM_NOW,
            mtim,
            now_nanos,
        );
        let payer = self.instance().storage_payer();
        wasi_fs::set_times_at(
            &self.filesystem,
            granted,
            path_flags,
            &path,
            access,
            modified,
            now_nanos,
            &payer,
        )
        .await
        .map_or_else(p1_errno_from_fs, |()| p1::errno::SUCCESS)
    }
}

pub(super) fn add_wasi_p1_imports<CpuImpl, Net, StorageImpl, VsockImpl>(
    linker: &mut CoreLinker<CompilerCoreStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
) -> Result<(), ProgramExecError>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "random_get",
            |caller: Caller<'_, CompilerCoreStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             ptr: i32,
             len: i32|
             -> i32 {
                fill_random(
                    caller.data().memory(),
                    &caller.data().context.shared.entropy,
                    caller.data().context.runtime_state.root_entropy(),
                    GuestAddress::wasm32(ptr as u32),
                    len as u32,
                )
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap("wasi_snapshot_preview1", "sched_yield", || -> i32 {
            p1::errno::SUCCESS
        })
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "clock_time_get",
            |caller: Caller<'_, CompilerCoreStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             _id: i32,
             _precision: i64,
             ptr: i32|
             -> i32 {
                write_u64(
                    caller.data().memory(),
                    GuestAddress::wasm32(ptr as u32),
                    crate::monotonic_nanos(&caller.data().context.cpu),
                )
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_write",
            |caller: Caller<'_, CompilerCoreStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             fd: i32,
             iovs: i32,
             iovs_len: i32,
             nwritten: i32|
             -> i32 {
                fd_write(caller, fd, iovs as u32, iovs_len as u32, nwritten as u32)
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "path_open",
            |_fd: i32,
             _dirflags: i32,
             _path: i32,
             _path_len: i32,
             _oflags: i32,
             _fs_rights_base: i64,
             _fs_rights_inheriting: i64,
             _fdflags: i32,
             _opened_fd: i32|
             -> i32 { p1::errno::BADF },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "environ_get",
            |caller: Caller<'_, CompilerCoreStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             environ: i32,
             buf: i32|
             -> i32 { compiler_environ_get(caller, environ as u32, buf as u32) },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "environ_sizes_get",
            |caller: Caller<'_, CompilerCoreStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             count: i32,
             size: i32|
             -> i32 {
                let thread_count = caller.data().context.shared.worker_threads();
                let env_len = compiler_rayon_env_len(thread_count);
                let memory = caller.data().memory();
                let first = write_u32(memory, GuestAddress::wasm32(count as u32), 1);
                let second = write_u32(memory, GuestAddress::wasm32(size as u32), env_len);
                first.max(second)
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_fdstat_get",
            |caller: Caller<'_, CompilerCoreStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             fd: i32,
             stat: i32|
             -> i32 { compiler_fd_fdstat_get(caller, fd, stat as u32) },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_close",
            |mut caller: Caller<'_, CompilerCoreStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             fd: i32|
             -> i32 { caller.data_mut().preview1_descriptors.close(fd) },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_prestat_get",
            |_fd: i32, _buf: i32| -> i32 { p1::errno::BADF },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_prestat_dir_name",
            |_fd: i32, _path: i32, _len: i32| -> i32 { p1::errno::BADF },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap("wasi_snapshot_preview1", "proc_exit", |code: i32| -> () {
            panic!("compiler plugin called proc_exit({code})")
        })
        .map_err(map_program_runtime_error)?;
    Ok(())
}

pub(super) fn add_wasi_thread_spawn<CpuImpl, Net, StorageImpl, VsockImpl>(
    linker: &mut CoreLinker<CompilerCoreStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
) -> Result<(), ProgramExecError>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    linker
        .func_wrap(
            "wasi",
            "thread-spawn",
            |caller: Caller<'_, CompilerCoreStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             start_arg: i32|
             -> i32 {
                let context = caller.data().context.clone();
                let next = context.shared.next_thread_id.try_update(
                    AtomicOrdering::Relaxed,
                    AtomicOrdering::Relaxed,
                    |value| (value <= 0x1fff_fffe).then_some(value + 1),
                );
                let Ok(previous) = next else {
                    return -1;
                };
                let thread_id = previous + 1;
                let worker_slot = context
                    .shared
                    .session_worker_cursor
                    .fetch_add(1, AtomicOrdering::Relaxed);
                let preferred = context.affinity_plan.worker(worker_slot);
                let instance_pre = context
                    .shared
                    .instance_pre
                    .get()
                    .unwrap_or_else(|| panic!("compiler thread-spawn called before instance pre"))
                    .clone();
                let spawner = context.spawner.clone();
                let affinity_plan = context.affinity_plan.clone();
                let shared = context.shared.clone();
                let spawned_ns = crate::monotonic_nanos(&context.cpu);
                let task = affinity_plan.spawn_pinned(&spawner, preferred, async move {
                    let started_ns = crate::monotonic_nanos(&context.cpu);
                    let processor = helios_hal::cpu::current_processor().id();
                    // The worker's own store, accounted and driven like the
                    // compile's main store and every program's.
                    let mut store = wasmtime::Store::new(
                        instance_pre.module().engine(),
                        CompilerCoreStore::new(context),
                    );
                    let drive = configure_compiler_core_store(&mut store);
                    let (result, instantiated_ns) = match drive
                        .instantiate(&mut store, &instance_pre)
                        .await
                    {
                        Ok(instance) => {
                            let start = instance
                                .get_typed_func::<(i32, i32), ()>(&mut store, "wasi_thread_start");
                            let instantiated_ns = crate::monotonic_nanos(&store.data().context.cpu);
                            let result = match start {
                                Ok(start) => {
                                    drive.call(&mut store, &start, (thread_id, start_arg)).await
                                }
                                Err(error) => Err(error),
                            };
                            (result, instantiated_ns)
                        }
                        Err(error) => {
                            let instantiated_ns = crate::monotonic_nanos(&store.data().context.cpu);
                            (Err(error), instantiated_ns)
                        }
                    };
                    let finished_ns = crate::monotonic_nanos(&store.data().context.cpu);
                    // A trap here is the compile's: the other stores are told
                    // by the condemnation, and the requester gets this error.
                    let trap = result.err().and_then(|error| {
                        tracing::error!(thread_id, "compiler plugin thread failed: {error:#}");
                        store.data().context.condemn_for_store_end(error)
                    });
                    SharedMemoryThreadReport {
                        trap,
                        thread_id,
                        processor,
                        spawned_ns,
                        started_ns,
                        instantiated_ns,
                        finished_ns,
                    }
                });
                shared.thread_tasks.lock().push(task);
                thread_id
            },
        )
        .map_err(map_program_runtime_error)?;
    Ok(())
}

/// Installs the store's interrupt callback, registers the store for
/// kills and makes it the target of its process's signals, for as long as
/// the returned registration lives.
pub(super) fn configure_preview1_program_store<CpuImpl, Net, StorageImpl, VsockImpl>(
    store: &mut wasmtime::Store<Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
) -> StoreInterrupts<CpuImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    // No call hook: see `store_with_state`. Turns are accounted where
    // the call that drives this store is polled, and signals and kills
    // reach the guest at its interrupt checks.
    store.interrupt_callback(|mut caller| caller.data_mut().on_interrupt());
    // A program store has no OOM-kill route: a stack reserve the pool
    // cannot back ends the program with its typed out-of-memory failure.
    crate::wasmtime_adapter::store::install_stack_reserve(store, |_, _| {});
    let interrupts = store.data().interrupts.clone();
    let instance = store.data().instance().id();
    let registration = interrupts.register(instance, store, store.data().cpu.clone());
    // The thread's mailbox needs a target as well, so a running thread
    // meets a signal raised on it at its next interrupt check.
    store.data().signal_state.attach(SignalTarget {
        interrupts: interrupts.clone(),
        instance,
    });
    store.data().thread_signals.attach(SignalTarget {
        interrupts,
        instance,
    });
    registration
}

pub(super) fn preview1_program_linker<CpuImpl, Net, StorageImpl, VsockImpl>(
    engine: &wasmtime::Engine,
) -> Result<CoreLinker<Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>, ProgramExecError>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let mut linker = CoreLinker::new(engine);
    add_preview1_program_imports(&mut linker)?;
    Ok(linker)
}

pub(super) fn add_preview1_program_imports<CpuImpl, Net, StorageImpl, VsockImpl>(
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
            "wasi_snapshot_preview1",
            "args_sizes_get",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             argc: i32,
             argv_buf_size: i32|
             -> i32 {
                p1_args_sizes_get(&mut caller, argc as u32, argv_buf_size as u32)
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "args_get",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             argv: i32,
             argv_buf: i32|
             -> i32 { p1_args_get(&mut caller, argv as u32, argv_buf as u32) },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "environ_sizes_get",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             count: i32,
             size: i32|
             -> i32 { p1_environ_sizes_get(&mut caller, count as u32, size as u32) },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "environ_get",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             environ: i32,
             environ_buf: i32|
             -> i32 { p1_environ_get(&mut caller, environ as u32, environ_buf as u32) },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "clock_res_get",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             id: i32,
             resolution: i32|
             -> i32 { p1_clock_res_get(&mut caller, id, resolution as u32) },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "clock_time_get",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             id: i32,
             _precision: i64,
             timestamp: i32|
             -> i32 { p1_clock_time_get(&mut caller, id, timestamp as u32) },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "sched_yield",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             ()| {
                Box::new(async move {
                    crate::yield_now().await;
                    p1_finish_errno_call(&mut caller, p1::errno::SUCCESS).await
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "random_get",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             ptr: i32,
             len: i32|
             -> i32 { p1_random_get(&mut caller, ptr as u32, len as u32) },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "fd_write",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, iovs, iovs_len, nwritten): (i32, i32, i32, i32)| {
                Box::new(async move {
                    let answer = p1_fd_write(
                        &mut caller,
                        fd,
                        iovs as u32,
                        iovs_len as u32,
                        nwritten as u32,
                    )
                    .await;
                    p1_finish_async_call(&mut caller, answer).await
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "fd_read",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, iovs, iovs_len, nread): (i32, i32, i32, i32)| {
                Box::new(async move {
                    let answer =
                        p1_fd_read(&mut caller, fd, iovs as u32, iovs_len as u32, nread as u32)
                            .await;
                    p1_finish_async_call(&mut caller, answer).await
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_close",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             fd: i32|
             -> i32 { caller.data_mut().descriptors.close(fd) },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_prestat_get",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             fd: i32,
             buf: i32|
             -> i32 { p1_fd_prestat_get(&mut caller, fd, buf as u32) },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_prestat_dir_name",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             fd: i32,
             path: i32,
             len: i32|
             -> i32 {
                p1_fd_prestat_dir_name(&mut caller, fd, path as u32, len as u32)
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_fdstat_get",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             fd: i32,
             stat: i32|
             -> i32 { p1_fd_fdstat_get(&mut caller, fd, stat as u32) },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_fdstat_set_flags",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             fd: i32,
             fdflags: i32|
             -> i32 { p1_fd_fdstat_set_flags(&mut caller, fd, fdflags as u16) },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "fd_fdstat_set_rights",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, rights_base, rights_inheriting): (i32, i64, i64)| {
                Box::new(async move {
                    p1_fd_fdstat_set_rights(
                        &mut caller,
                        fd,
                        rights_base as u64,
                        rights_inheriting as u64,
                    )
                    .await
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "fd_filestat_get",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, stat): (i32, i32)| {
                Box::new(
                    async move { p1_reply(p1_fd_filestat_get(&mut caller, fd, stat as u32).await) },
                )
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "fd_filestat_set_size",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, size): (i32, i64)| {
                Box::new(async move { p1_fd_filestat_set_size(&mut caller, fd, size as u64).await })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "fd_filestat_set_times",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, atim, mtim, fstflags): (i32, i64, i64, i32)| {
                Box::new(async move {
                    p1_fd_filestat_set_times(
                        &mut caller,
                        fd,
                        atim as u64,
                        mtim as u64,
                        fstflags as u16,
                    )
                    .await
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_advise",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             fd: i32,
             _offset: i64,
             _len: i64,
             _advice: i32|
             -> i32 { p1_fd_advise(&mut caller, fd) },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "fd_allocate",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, offset, len): (i32, i64, i64)| {
                Box::new(
                    async move { p1_fd_allocate(&mut caller, fd, offset as u64, len as u64).await },
                )
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "fd_datasync",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd,): (i32,)| {
                Box::new(async move { p1_fd_datasync(&mut caller, fd).await })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "fd_sync",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd,): (i32,)| {
                Box::new(async move { p1_fd_sync(&mut caller, fd).await })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "fd_pread",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, iovs, iovs_len, offset, nread): (i32, i32, i32, i64, i32)| {
                Box::new(async move {
                    p1_reply(
                        p1_fd_pread(
                            &mut caller,
                            fd,
                            iovs as u32,
                            iovs_len as u32,
                            offset as u64,
                            nread as u32,
                        )
                        .await,
                    )
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "fd_pwrite",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, iovs, iovs_len, offset, nwritten): (i32, i32, i32, i64, i32)| {
                Box::new(async move {
                    p1_reply(
                        p1_fd_pwrite(
                            &mut caller,
                            fd,
                            iovs as u32,
                            iovs_len as u32,
                            offset as u64,
                            nwritten as u32,
                        )
                        .await,
                    )
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "fd_readdir",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, buf, buf_len, cookie, bufused): (i32, i32, i32, i64, i32)| {
                Box::new(async move {
                    p1_reply(
                        p1_fd_readdir(
                            &mut caller,
                            fd,
                            buf as u32,
                            buf_len as u32,
                            cookie as u64,
                            bufused as u32,
                        )
                        .await,
                    )
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_renumber",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             from: i32,
             to: i32|
             -> i32 { p1_fd_renumber(&mut caller, from, to) },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "fd_seek",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, offset, whence, new_offset): (i32, i64, i32, i32)| {
                Box::new(async move {
                    p1_reply(
                        p1_fd_seek(&mut caller, fd, offset, whence as u8, new_offset as u32).await,
                    )
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "fd_tell",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, offset): (i32, i32)| {
                Box::new(async move { p1_reply(p1_fd_tell(&mut caller, fd, offset as u32).await) })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "path_open",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (
                fd,
                dirflags,
                path,
                path_len,
                oflags,
                fs_rights_base,
                _fs_rights_inheriting,
                fdflags,
                opened_fd,
            ): (i32, i32, i32, i32, i32, i64, i64, i32, i32)| {
                Box::new(async move {
                    p1_reply(
                        p1_path_open(
                            &mut caller,
                            PathOpenArgs {
                                fd,
                                dirflags: dirflags as u32,
                                path: path as u32,
                                path_len: path_len as u32,
                                oflags: oflags as u16,
                                rights: fs_rights_base as u64,
                                fdflags: fdflags as u16,
                                opened_fd: opened_fd as u32,
                            },
                        )
                        .await,
                    )
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    add_preview1_program_remaining_imports(linker)?;
    add_wasix_program_imports(linker)?;
    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "proc_exit",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             code: i32|
             -> wasmtime::Result<()> {
                caller.data_mut().request_exit(code as u32);
                Err(wasmtime::Error::new(Preview1Exit))
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .alias_module("wasi_snapshot_preview1", "wasi_unstable")
        .map_err(map_program_runtime_error)?;
    Ok(())
}

pub(super) fn add_preview1_program_remaining_imports<CpuImpl, Net, StorageImpl, VsockImpl>(
    linker: &mut CoreLinker<Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
) -> Result<(), ProgramExecError>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "path_create_directory",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, path, path_len): (i32, i32, i32)| {
                Box::new(async move {
                    p1_reply(
                        p1_path_create_directory(&mut caller, fd, path as u32, path_len as u32)
                            .await,
                    )
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "path_filestat_get",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, flags, path, path_len, stat): (i32, i32, i32, i32, i32)| {
                Box::new(async move {
                    p1_reply(
                        p1_path_filestat_get(
                            &mut caller,
                            fd,
                            flags as u32,
                            path as u32,
                            path_len as u32,
                            stat as u32,
                        )
                        .await,
                    )
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "path_filestat_set_times",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, flags, path, path_len, atim, mtim, fstflags): (
                i32,
                i32,
                i32,
                i32,
                i64,
                i64,
                i32,
            )| {
                Box::new(async move {
                    p1_reply(
                        p1_path_filestat_set_times(
                            &mut caller,
                            fd,
                            flags as u32,
                            path as u32,
                            path_len as u32,
                            atim as u64,
                            mtim as u64,
                            fstflags as u16,
                        )
                        .await,
                    )
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "path_link",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (old_fd, old_flags, old_path, old_path_len, new_fd, new_path, new_path_len): (
                i32,
                i32,
                i32,
                i32,
                i32,
                i32,
                i32,
            )| {
                Box::new(async move {
                    p1_reply(
                        p1_path_link(
                            &mut caller,
                            old_fd,
                            old_flags as u32,
                            old_path as u32,
                            old_path_len as u32,
                            new_fd,
                            new_path as u32,
                            new_path_len as u32,
                        )
                        .await,
                    )
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "path_readlink",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, path, path_len, buf, buf_len, bufused): (
                i32,
                i32,
                i32,
                i32,
                i32,
                i32,
            )| {
                Box::new(async move {
                    p1_reply(
                        p1_path_readlink(
                            &mut caller,
                            fd,
                            path as u32,
                            path_len as u32,
                            buf as u32,
                            buf_len as u32,
                            bufused as u32,
                        )
                        .await,
                    )
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "path_remove_directory",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, path, path_len): (i32, i32, i32)| {
                Box::new(async move {
                    p1_reply(
                        p1_path_remove_directory(&mut caller, fd, path as u32, path_len as u32)
                            .await,
                    )
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "path_rename",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (old_fd, old_path, old_path_len, new_fd, new_path, new_path_len): (
                i32,
                i32,
                i32,
                i32,
                i32,
                i32,
            )| {
                Box::new(async move {
                    p1_reply(
                        p1_path_rename(
                            &mut caller,
                            old_fd,
                            old_path as u32,
                            old_path_len as u32,
                            new_fd,
                            new_path as u32,
                            new_path_len as u32,
                        )
                        .await,
                    )
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "path_symlink",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (old_path, old_path_len, fd, new_path, new_path_len): (
                i32,
                i32,
                i32,
                i32,
                i32,
            )| {
                Box::new(async move {
                    p1_reply(
                        p1_path_symlink(
                            &mut caller,
                            old_path as u32,
                            old_path_len as u32,
                            fd,
                            new_path as u32,
                            new_path_len as u32,
                        )
                        .await,
                    )
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "path_unlink_file",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, path, path_len): (i32, i32, i32)| {
                Box::new(async move {
                    p1_reply(
                        p1_path_unlink_file(&mut caller, fd, path as u32, path_len as u32).await,
                    )
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "poll_oneoff",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (subscriptions, events, nsubscriptions, nevents): (i32, i32, i32, i32)| {
                Box::new(async move {
                    let answer = p1_poll_oneoff(
                        &mut caller,
                        subscriptions as u32,
                        events as u32,
                        nsubscriptions as u32,
                        nevents as u32,
                    )
                    .await;
                    p1_finish_async_call(&mut caller, answer).await
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "proc_raise",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (signal,): (i32,)| {
                Box::new(async move { p1_proc_raise(&mut caller, signal).await })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "sock_accept",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, fdflags, fd_out): (i32, i32, i32)| {
                Box::new(async move {
                    p1_reply(p1_sock_accept(&mut caller, fd, fdflags, fd_out as u32).await)
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "sock_recv",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, ri_data, ri_data_len, ri_flags, ro_datalen, ro_flags): (
                i32,
                i32,
                i32,
                i32,
                i32,
                i32,
            )| {
                Box::new(async move {
                    p1_reply(
                        p1_sock_recv(
                            &mut caller,
                            fd,
                            ri_data as u32,
                            ri_data_len as u32,
                            ri_flags as u16,
                            ro_datalen as u32,
                            ro_flags as u32,
                        )
                        .await,
                    )
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "sock_send",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, si_data, si_data_len, si_flags, so_datalen): (
                i32,
                i32,
                i32,
                i32,
                i32,
            )| {
                Box::new(async move {
                    p1_reply(
                        p1_sock_send(
                            &mut caller,
                            fd,
                            si_data as u32,
                            si_data_len as u32,
                            si_flags as u16,
                            so_datalen as u32,
                        )
                        .await,
                    )
                })
            },
        )
        .map_err(map_program_runtime_error)?;
    linker
        .func_wrap_async(
            "wasi_snapshot_preview1",
            "sock_shutdown",
            |mut caller: Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
             (fd, how): (i32, i32)| {
                Box::new(async move { p1_sock_shutdown(&mut caller, fd, how as u8).await })
            },
        )
        .map_err(map_program_runtime_error)?;
    Ok(())
}

pub(super) fn p1_args_sizes_get<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    argc: u32,
    argv_buf_size: u32,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let count = match u32::try_from(caller.data().arguments.len()) {
        Ok(count) => count,
        Err(_) => return p1::errno::OVERFLOW,
    };
    let size = match nul_terminated_list_size(caller.data().arguments.iter().map(String::as_str)) {
        Some(size) => size,
        None => return p1::errno::OVERFLOW,
    };
    let Some(memory) = p1_memory(caller) else {
        return p1::errno::FAULT;
    };
    p1_write_u32(caller, memory, GuestAddress::wasm32(argc), count).max(p1_write_u32(
        caller,
        memory,
        GuestAddress::wasm32(argv_buf_size),
        size,
    ))
}

pub(super) fn p1_args_get<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    argv: u32,
    argv_buf: u32,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let values = caller.data().arguments.clone();
    p1_write_string_array(
        caller,
        GuestAddress::wasm32(argv),
        GuestAddress::wasm32(argv_buf),
        values.iter().map(String::as_str),
    )
}

pub(super) fn p1_environ_sizes_get<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    count: u32,
    size: u32,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let env = p1_environment_strings(caller.data());
    let env_count = match u32::try_from(env.len()) {
        Ok(count) => count,
        Err(_) => return p1::errno::OVERFLOW,
    };
    let env_size = match nul_terminated_list_size(env.iter().map(String::as_str)) {
        Some(size) => size,
        None => return p1::errno::OVERFLOW,
    };
    let Some(memory) = p1_memory(caller) else {
        return p1::errno::FAULT;
    };
    p1_write_u32(caller, memory, GuestAddress::wasm32(count), env_count).max(p1_write_u32(
        caller,
        memory,
        GuestAddress::wasm32(size),
        env_size,
    ))
}

pub(super) fn p1_environ_get<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    environ: u32,
    environ_buf: u32,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let env = p1_environment_strings(caller.data());
    p1_write_string_array(
        caller,
        GuestAddress::wasm32(environ),
        GuestAddress::wasm32(environ_buf),
        env.iter().map(String::as_str),
    )
}

pub(super) fn p1_clock_res_get<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    id: i32,
    resolution: u32,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    match id {
        0 | 1 => {
            let Some(memory) = p1_memory(caller) else {
                return p1::errno::FAULT;
            };
            p1_write_u64(caller, memory, GuestAddress::wasm32(resolution), 1)
        }
        _ => p1::errno::INVAL,
    }
}

pub(super) fn p1_clock_time_get<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    id: i32,
    timestamp: u32,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let value = match id {
        0 => caller.data().system_time_nanos(),
        1 => caller.data().now_nanos(),
        _ => return p1::errno::INVAL,
    };
    let Some(memory) = p1_memory(caller) else {
        return p1::errno::FAULT;
    };
    p1_write_u64(caller, memory, GuestAddress::wasm32(timestamp), value)
}

pub(super) fn p1_random_get<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    ptr: u32,
    len: u32,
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
    let store = caller.data_mut();
    p1_fill_random(memory, GuestAddress::wasm32(ptr), len, |chunk| {
        store
            .entropy
            .fill_secure(store.runtime_state.root_entropy(), chunk);
    })
}

pub(super) fn p1_record_kernel_profile<CpuImpl, Net, StorageImpl, VsockImpl>(
    store: &Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>,
    syscall: &'static str,
    started_ticks: u64,
) where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    if store.runtime_state.profiling_enabled() {
        store.runtime_state.record_profile_stack_parts(
            ProfileScope::Kernel,
            "kernel;preview1;",
            syscall,
            store.cpu.now().ticks().saturating_sub(started_ticks),
        );
    }
}

pub(super) fn p1_kernel_profile_start<CpuImpl, Net, StorageImpl, VsockImpl>(
    store: &Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>,
) -> Option<u64>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    store
        .runtime_state
        .profiling_enabled()
        .then(|| store.cpu.now().ticks())
}

pub(super) fn p1_record_optional_kernel_profile<CpuImpl, Net, StorageImpl, VsockImpl>(
    store: &Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>,
    syscall: &'static str,
    started_ticks: Option<u64>,
) where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    if let Some(started_ticks) = started_ticks {
        p1_record_kernel_profile(store, syscall, started_ticks);
    }
}

pub(super) async fn p1_fd_write<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    iovs: u32,
    iovs_len: u32,
    nwritten: u32,
) -> Result<i32, P1Stop>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let started = caller.data().cpu.now().ticks();
    let result = p1_fd_write_inner(
        caller,
        fd,
        GuestAddress::wasm32(iovs),
        iovs_len,
        GuestAddress::wasm32(nwritten),
    )
    .await;
    p1_record_kernel_profile(caller.data(), "fd_write", started);
    result
}

pub(super) async fn p1_fd_write_inner<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    iovs: GuestAddress,
    iovs_len: u32,
    nwritten: GuestAddress,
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
    let layout = p1_read_iovs_with_byte_len(&memory, iovs, iovs_len).await?;
    let written = p1_write_descriptor(caller, fd, &memory, &layout).await?;
    memory.write_u32(nwritten, written).await?;
    Ok(p1::errno::SUCCESS)
}

pub(super) async fn p1_fd_read<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    iovs: u32,
    iovs_len: u32,
    nread: u32,
) -> Result<i32, P1Stop>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let started = caller.data().cpu.now().ticks();
    let result = p1_fd_read_inner(
        caller,
        fd,
        GuestAddress::wasm32(iovs),
        iovs_len,
        GuestAddress::wasm32(nread),
    )
    .await;
    p1_record_kernel_profile(caller.data(), "fd_read", started);
    result
}

pub(super) async fn p1_fd_read_inner<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    iovs: GuestAddress,
    iovs_len: u32,
    nread: GuestAddress,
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
    let layout = p1_read_iovs_with_byte_len(&memory, iovs, iovs_len).await?;
    let capacity = layout.byte_len;
    match caller.data().descriptors.get_cloned(fd) {
        Some(Preview1Descriptor::PipeRead { reader, .. }) => {
            p1_read_channel_into_iovs(&memory, &layout, &reader, nread).await?;
            return Ok(p1::errno::SUCCESS);
        }
        Some(Preview1Descriptor::Stdin { carry }) if carry.is_empty() => {
            if let crate::ComponentInputRoute::Child(stdin_rx) = caller.data().stdin_route() {
                p1_read_channel_into_iovs(&memory, &layout, &stdin_rx, nread).await?;
                return Ok(p1::errno::SUCCESS);
            }
        }
        _ => {}
    }
    let bytes = match caller.data().descriptors.get_cloned(fd) {
        Some(Preview1Descriptor::Stdin { .. }) => caller.data_mut().read_stdin(fd, capacity).await,
        Some(Preview1Descriptor::PipeRead { reader, .. }) => reader
            .read_limit(capacity as usize)
            .await
            .unwrap_or_default(),
        Some(Preview1Descriptor::File(file)) => {
            let namespace = p1_namespace(caller);
            return p1_read_file_into_iovs(&namespace, &file, &memory, &layout, None, nread).await;
        }
        _ => p1_read_descriptor(caller, fd, capacity).await?,
    };
    // The read above awaited, so the guest's buffers are checked again as
    // each is written.
    memory
        .write_iovs_from_bytes(&layout.iovs, &bytes, nread)
        .await?;
    Ok(p1::errno::SUCCESS)
}

/// Copies directly from `reader`'s ring buffer into the guest's scatter
/// iovecs with zero kernel heap allocations.
async fn p1_read_channel_into_iovs(
    memory: &Preview1AsyncMemory,
    layout: &Preview1IovLayout,
    reader: &crate::ByteReader,
    nread: GuestAddress,
) -> Result<(), GuestAccessError> {
    if layout.byte_len == 0 {
        memory.write_u32(nread, 0).await?;
        return Ok(());
    }
    loop {
        if !reader.has_buffered_data() {
            reader.readable().await;
        }
        let mut written = 0u32;
        for &(ptr, len) in &layout.iovs {
            if len == 0 {
                continue;
            }
            let outcome = memory
                .write_into_slice_or_staged(GuestAddress::wasm32(ptr), len as usize, |dst| {
                    let outcome = reader.try_read_into(dst);
                    let written = match outcome {
                        crate::TryReadInto::Ready(n) => n,
                        crate::TryReadInto::Pending | crate::TryReadInto::Eof => 0,
                    };
                    (written, outcome)
                })
                .await?;
            match outcome {
                crate::TryReadInto::Ready(n) => {
                    written += n as u32;
                    if n < len as usize {
                        break;
                    }
                }
                crate::TryReadInto::Pending | crate::TryReadInto::Eof => break,
            }
        }
        if written > 0 || reader.is_writer_closed() || reader.is_reader_closed() {
            memory.write_u32(nread, written).await?;
            return Ok(());
        }
    }
}

pub(super) fn p1_fd_prestat_get<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    buf: u32,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let Some(guest_name_len) = caller.data().descriptors.with(|descriptors| {
        let Some(Preview1Descriptor::Preopen { guest_name, .. }) = descriptors.get(fd) else {
            return None;
        };
        Some(guest_name.len())
    }) else {
        return p1::errno::BADF;
    };
    let len = match u32::try_from(guest_name_len) {
        Ok(len) => len,
        Err(_) => return p1::errno::OVERFLOW,
    };
    let Some(memory) = p1_memory(caller) else {
        return p1::errno::FAULT;
    };
    let buf = GuestAddress::wasm32(buf);
    p1_write_u8(caller, memory, buf, 0).max(p1_write_u32(caller, memory, buf.offset(4), len))
}

pub(super) fn p1_fd_prestat_dir_name<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    path: u32,
    len: u32,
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
    let Some(guest_name) = caller.data().descriptors.with(|descriptors| {
        let Some(Preview1Descriptor::Preopen { guest_name, .. }) = descriptors.get(fd) else {
            return None;
        };
        Some(guest_name.clone())
    }) else {
        return p1::errno::BADF;
    };
    let bytes = guest_name.as_bytes();
    if bytes.len() != len as usize {
        return p1::errno::INVAL;
    }
    preview1_write_memory(memory, GuestAddress::wasm32(path), bytes)
}

pub(super) fn p1_fdstat_bytes(filetype: u8, fdflags: u16, rights: u64) -> [u8; 24] {
    let mut bytes = [0; 24];
    bytes[0] = filetype;
    bytes[2..4].copy_from_slice(&fdflags.to_le_bytes());
    bytes[8..16].copy_from_slice(&rights.to_le_bytes());
    bytes[16..24].copy_from_slice(&rights.to_le_bytes());
    bytes
}

pub(super) fn p1_fd_fdstat_get<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    stat: u32,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let Some((filetype, fdflags, rights)) = caller.data().descriptors.with(|descriptors| {
        let descriptor = descriptors.get(fd)?;
        let filetype = match descriptor {
            Preview1Descriptor::Stdin { .. } => 2,
            Preview1Descriptor::Stdout | Preview1Descriptor::Stderr => 2,
            Preview1Descriptor::PipeRead { .. }
            | Preview1Descriptor::PipeWrite { .. }
            | Preview1Descriptor::FifoRead(_)
            | Preview1Descriptor::FifoWrite(_)
            | Preview1Descriptor::FifoReadWrite(_) => 2,
            Preview1Descriptor::Event(_)
            | Preview1Descriptor::Timer(_)
            | Preview1Descriptor::Signal(_)
            | Preview1Descriptor::PidFd(_)
            | Preview1Descriptor::NsFd(_)
            | Preview1Descriptor::Epoll(_)
            | Preview1Descriptor::Inotify(_) => 2,
            Preview1Descriptor::Preopen { .. } => 3,
            Preview1Descriptor::File(file) => p1_filetype(file.node().kind),
            Preview1Descriptor::NullDevice
            | Preview1Descriptor::PseudoDevice(_)
            | Preview1Descriptor::PtyMaster(_)
            | Preview1Descriptor::PtySlave(_) => 2,
            Preview1Descriptor::Socket(_) => 6,
        };
        let fdflags = descriptors.fdflags(fd).unwrap_or(0);
        let rights = p1_descriptor_rights(descriptor);
        Some((filetype, fdflags, rights))
    }) else {
        return p1::errno::BADF;
    };
    let Some(memory) = p1_memory(caller) else {
        return p1::errno::FAULT;
    };
    preview1_write_memory(
        memory,
        GuestAddress::wasm32(stat),
        &p1_fdstat_bytes(filetype, fdflags, rights),
    )
}

pub(super) fn p1_fd_fdstat_set_flags<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    fdflags: u16,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    caller
        .data()
        .descriptors
        .with_mut(|descriptors| match descriptors.get(fd) {
            Some(Preview1Descriptor::File(_) | Preview1Descriptor::NullDevice)
                if p1_file_fdflags_supported(fdflags) =>
            {
                descriptors.set_fdflags(fd, fdflags)
            }
            Some(Preview1Descriptor::Socket(_)) if p1_socket_fdflags_supported(fdflags) => {
                descriptors.set_fdflags(fd, fdflags)
            }
            Some(_) if fdflags == 0 => descriptors.set_fdflags(fd, fdflags),
            Some(_) => p1::errno::INVAL,
            None => p1::errno::BADF,
        })
}

pub(super) async fn p1_fd_fdstat_set_rights<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    rights_base: u64,
    rights_inheriting: u64,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let requested = rights_base | rights_inheriting;
    let file_to_tell = match caller.data().descriptors.with(|descriptors| {
        let Some(descriptor) = descriptors.get(fd) else {
            return Err(p1::errno::BADF);
        };
        let current = p1_descriptor_rights(descriptor);
        if requested & !current != 0 {
            return Err(p1::errno::NOTCAPABLE);
        }
        Ok(match descriptor {
            Preview1Descriptor::File(file) => Some(file.clone()),
            _ => None,
        })
    }) {
        Ok(file) => file,
        Err(errno) => return errno,
    };
    let lowered_flags = p1_descriptor_flags(requested, 0);
    let file_offset = match file_to_tell {
        Some(file) => Some(p1_tell_open_file(&file).await),
        None => None,
    };
    caller.data().descriptors.with_mut(|descriptors| {
        let Some(entry) = descriptors.get_entry_mut(fd) else {
            return p1::errno::BADF;
        };
        match &mut entry.descriptor {
            Preview1Descriptor::Preopen { descriptor, .. } => {
                descriptor.flags &= lowered_flags;
            }
            // Rights belong to the descriptor in preview1, and a node handle
            // carries the rights it was opened with, so a file descriptor whose
            // rights narrow becomes its own open of the same node, at the offset
            // and with the status flags it had; its duplicates keep the rights
            // and the description they shared.
            Preview1Descriptor::File(file) => {
                let Some(offset) = file_offset else {
                    return p1::errno::BADF;
                };
                let mut node = file.node().clone();
                node.flags &= lowered_flags;
                let narrowed = OpenFile::new_at(node, offset);
                let own = Preview1DescriptorEntry::new(
                    Preview1Descriptor::File(narrowed),
                    entry.close_on_exec,
                );
                own.set_fdflags(entry.fdflags());
                *entry = own;
            }
            _ => {}
        }
        p1::errno::SUCCESS
    })
}

pub(super) async fn p1_fd_filestat_get<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    stat: u32,
) -> Result<i32, P1Stop>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let stat = GuestAddress::wasm32(stat);
    let inspected = caller.data().descriptors.with(|descriptors| {
        let descriptor = descriptors.get(fd)?;
        if let Some(synthetic) = p1_synthetic_descriptor_stat(descriptor) {
            return Some(Ok(synthetic));
        }
        p1_fs_descriptor(Some(descriptor)).cloned().map(Err)
    });
    let fs_descriptor = match inspected {
        Some(Ok((identity, stat_value))) => {
            return p1_write_filestat(caller, stat, identity, stat_value).await;
        }
        Some(Err(descriptor)) => descriptor,
        None => return Ok(p1::errno::BADF),
    };
    let namespace = p1_namespace(caller);
    let metadata = match wasi_fs::stat_descriptor(&namespace, &fs_descriptor).await {
        Ok(metadata) => metadata,
        Err(error) => return Ok(p1_errno_from_fs(error)),
    };
    let identity = crate::object_identity(&metadata);
    let stat_value = wasi_fs::descriptor_stat(&metadata);
    p1_write_filestat(caller, stat, identity, stat_value).await
}

/// Resolves `path` below the directory `base` to its object identity and
/// descriptor stat, the way `stat-at` does: `base` must be readable, which
/// is proved before the path is resolved.
pub(super) async fn p1_stat_below<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    base: &FsDescriptor,
    path_flags: fs_types::PathFlags,
    path: &str,
) -> Result<(crate::ObjectIdentity, fs_types::DescriptorStat), i32>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let base = p1_grant(base)?;
    let namespace = p1_namespace(caller);
    let metadata = wasi_fs::stat_at(&namespace, base, path_flags, path)
        .await
        .map_err(p1_errno_from_fs)?;
    Ok((
        crate::object_identity(&metadata),
        wasi_fs::descriptor_stat(&metadata),
    ))
}

/// The namespace the store's filesystem calls resolve through, owned so a
/// call can await on it while the store stays borrowable.
pub(super) fn p1_namespace<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
) -> Namespace<StorageImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    caller.data().filesystem.clone()
}

/// The filesystem descriptor behind a preview1 descriptor: an open file or
/// directory, or a preopen.
pub(super) fn p1_fs_descriptor<
    Net: ComponentHostNetwork,
    VsockImpl: crate::ComponentVsockService,
>(
    descriptor: Option<&Preview1Descriptor<Net, VsockImpl>>,
) -> Option<&FsDescriptor> {
    match descriptor {
        Some(Preview1Descriptor::Preopen { descriptor, .. }) => Some(descriptor),
        Some(Preview1Descriptor::File(file)) => Some(file.node()),
        _ => None,
    }
}

pub(super) async fn p1_fd_filestat_set_size<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    size: u64,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let Some(descriptor) = caller.data().descriptors.with(|descriptors| {
        let Some(Preview1Descriptor::File(file)) = descriptors.get(fd) else {
            return None;
        };
        Some(file.node().clone())
    }) else {
        return p1::errno::BADF;
    };
    let namespace = p1_namespace(caller);
    let now_nanos = caller.data().now_nanos();
    let payer = caller.data().instance().storage_payer();
    let file = match p1_grant(&descriptor) {
        Ok(file) => file,
        Err(errno) => return errno,
    };
    wasi_fs::set_size(&namespace, file, size, now_nanos, &payer)
        .await
        .map_or_else(p1_errno_from_fs, |()| p1::errno::SUCCESS)
}

pub(super) async fn p1_fd_filestat_set_times<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    atim: u64,
    mtim: u64,
    fstflags: u16,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let Some(descriptor) = caller
        .data()
        .descriptors
        .with(|descriptors| p1_fs_descriptor(descriptors.get(fd)).cloned())
    else {
        return p1::errno::BADF;
    };
    let target = match descriptor.grant_touch() {
        Ok(target) => target,
        Err(error) => return p1_errno_from_fs(error),
    };
    let (access, modified, now_nanos) = p1_set_times_arguments(caller, atim, mtim, fstflags);
    let namespace = p1_namespace(caller);
    let payer = caller.data().instance().storage_payer();
    wasi_fs::set_times(&namespace, target, access, modified, now_nanos, &payer)
        .await
        .map_or_else(p1_errno_from_fs, |()| p1::errno::SUCCESS)
}

/// The access time, the modification time and the current time, in
/// nanoseconds, that `fstflags` asks `fd_filestat_set_times` and
/// `path_filestat_set_times` to set.
fn p1_set_times_arguments<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    atim: u64,
    mtim: u64,
    fstflags: u16,
) -> (Option<u64>, Option<u64>, u64)
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let now_nanos = caller.data().system_time_nanos();
    let access = p1_timestamp_from_fstflags(
        fstflags,
        P1_FSTFLAG_ATIM,
        P1_FSTFLAG_ATIM_NOW,
        atim,
        now_nanos,
    );
    let modified = p1_timestamp_from_fstflags(
        fstflags,
        P1_FSTFLAG_MTIM,
        P1_FSTFLAG_MTIM_NOW,
        mtim,
        now_nanos,
    );
    (access, modified, now_nanos)
}

pub(super) fn p1_fd_advise<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    caller.data().descriptors.with(|descriptors| {
        descriptors
            .get(fd)
            .map_or(p1::errno::BADF, |_| p1::errno::SUCCESS)
    })
}

pub(super) async fn p1_fd_allocate<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    offset: u64,
    len: u64,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let end = match offset.checked_add(len) {
        Some(end) => end,
        None => return p1::errno::OVERFLOW,
    };
    let Some(descriptor) = caller.data().descriptors.with(|descriptors| {
        let Some(Preview1Descriptor::File(file)) = descriptors.get(fd) else {
            return None;
        };
        Some(file.node().clone())
    }) else {
        return p1::errno::BADF;
    };
    let namespace = p1_namespace(caller);
    let current = match wasi_fs::stat_descriptor(&namespace, &descriptor).await {
        Ok(metadata) => metadata.size,
        Err(error) => return p1_errno_from_fs(error),
    };
    if end <= current {
        return p1::errno::SUCCESS;
    }
    let now_nanos = caller.data().now_nanos();
    let payer = caller.data().instance().storage_payer();
    let file = match p1_grant(&descriptor) {
        Ok(file) => file,
        Err(errno) => return errno,
    };
    wasi_fs::set_size(&namespace, file, end, now_nanos, &payer)
        .await
        .map_or_else(p1_errno_from_fs, |()| p1::errno::SUCCESS)
}

pub(super) async fn p1_fd_datasync<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    p1_fd_sync_impl(caller, fd, true).await
}

pub(super) async fn p1_fd_sync<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    p1_fd_sync_impl(caller, fd, false).await
}

/// Backs `fd_sync` and `fd_datasync`: a filesystem object is made durable
/// by the filesystem that serves it. Stdio, pipes and `/dev/null` have no
/// write-back stage to flush, so success there is an accurate answer and
/// not a silent skip.
async fn p1_fd_sync_impl<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    data_only: bool,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let descriptor = match caller.data().descriptors.with(|descriptors| {
        let Some(descriptor) = descriptors.get(fd) else {
            return Err(p1::errno::BADF);
        };
        Ok(p1_fs_descriptor(Some(descriptor)).cloned())
    }) {
        Ok(Some(descriptor)) => descriptor,
        Ok(None) => return p1::errno::SUCCESS,
        Err(errno) => return errno,
    };
    let namespace = p1_namespace(caller);
    wasi_fs::sync(&namespace, &descriptor, data_only)
        .await
        .map_or_else(p1_errno_from_fs, |()| p1::errno::SUCCESS)
}

pub(super) async fn p1_fd_pread<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    iovs: u32,
    iovs_len: u32,
    offset: u64,
    nread: u32,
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
    let layout = p1_read_iovs_with_byte_len(&memory, GuestAddress::wasm32(iovs), iovs_len).await?;
    let Some(open) = caller.data().descriptors.with(|descriptors| {
        let Some(Preview1Descriptor::File(file)) = descriptors.get(fd) else {
            return None;
        };
        Some(file.clone())
    }) else {
        return Ok(p1::errno::BADF);
    };
    let namespace = p1_namespace(caller);
    p1_read_file_into_iovs(
        &namespace,
        &open,
        &memory,
        &layout,
        Some(offset),
        GuestAddress::wasm32(nread),
    )
    .await
}

/// Copies bytes from `open` directly into the guest's scatter `layout` when
/// the underlying mount supports synchronous direct reads (`MemoryFs`,
/// `BootFs`, `RootFs`), avoiding intermediate kernel heap allocations and
/// double copies. Falls back to `wasi_fs::read_resolved` for async mounts.
async fn p1_read_file_into_iovs<StorageImpl: crate::Storage>(
    namespace: &Namespace<StorageImpl>,
    open: &OpenFile<FsDescriptor>,
    memory: &Preview1AsyncMemory,
    layout: &Preview1IovLayout,
    at: Option<u64>,
    nread: GuestAddress,
) -> Result<i32, P1Stop> {
    let grant = match p1_grant(open.node()) {
        Ok(grant) => grant,
        Err(errno) => return Ok(errno),
    };
    let resolved = match wasi_fs::resolve_read(namespace, grant) {
        Ok(resolved) => resolved,
        Err(code) => return Ok(p1_errno_from_fs(code)),
    };
    let mut position = match at {
        Some(_) => None,
        None => Some(open.lock_position().await),
    };
    let start_offset = match (&position, at) {
        (Some(guard), None) => guard.get(),
        (None, Some(offset)) => offset,
        _ => unreachable!("either positioned or offset-advancing read"),
    };

    if layout.byte_len == 0 {
        match wasi_fs::try_read_resolved_into_sync(&resolved, start_offset, &mut []) {
            Some(Ok(_)) => {
                memory.write_u32(nread, 0).await?;
                return Ok(p1::errno::SUCCESS);
            }
            Some(Err(code)) => return Ok(p1_errno_from_fs(code)),
            None => {
                if let Err(code) = wasi_fs::read_resolved(&resolved, start_offset, 0).await {
                    return Ok(p1_errno_from_fs(code));
                }
                memory.write_u32(nread, 0).await?;
                return Ok(p1::errno::SUCCESS);
            }
        }
    }

    let mut written = 0u32;
    let mut cursor = start_offset;
    let mut fallback_async = false;
    for &(ptr, len) in &layout.iovs {
        if len == 0 {
            continue;
        }
        let outcome = memory
            .write_into_slice_or_staged(GuestAddress::wasm32(ptr), len as usize, |dst| {
                let outcome = wasi_fs::try_read_resolved_into_sync(&resolved, cursor, dst);
                let written = match outcome {
                    Some(Ok(n)) => n,
                    Some(Err(_)) | None => 0,
                };
                (written, outcome)
            })
            .await?;
        match outcome {
            Some(Ok(n)) => {
                written += n as u32;
                cursor = cursor.saturating_add(n as u64);
                if n < len as usize {
                    break;
                }
            }
            Some(Err(code)) => {
                if written > 0 {
                    break;
                }
                return Ok(p1_errno_from_fs(code));
            }
            None => {
                if written == 0 {
                    fallback_async = true;
                }
                break;
            }
        }
    }

    if fallback_async {
        let bytes =
            match wasi_fs::read_resolved(&resolved, start_offset, layout.byte_len as usize).await {
                Ok(bytes) => bytes,
                Err(code) => return Ok(p1_errno_from_fs(code)),
            };
        if let Some(guard) = position.as_mut() {
            guard.set(start_offset.saturating_add(bytes.len() as u64));
        }
        drop(position);
        memory
            .write_iovs_from_bytes(&layout.iovs, &bytes, nread)
            .await?;
        return Ok(p1::errno::SUCCESS);
    }

    if let Some(guard) = position.as_mut() {
        guard.set(cursor);
    }
    drop(position);
    memory.write_u32(nread, written).await?;
    Ok(p1::errno::SUCCESS)
}

/// Positioned read on `open` at `offset`: bypasses and preserves the open
/// file description's position lock and offset.
#[cfg(test)]
async fn p1_pread_open_file<StorageImpl: crate::Storage>(
    namespace: &Namespace<StorageImpl>,
    open: &OpenFile<FsDescriptor>,
    offset: u64,
    capacity: usize,
) -> Result<Bytes, i32> {
    let grant = p1_grant(open.node())?;
    wasi_fs::read(namespace, grant, offset, capacity)
        .await
        .map_err(p1_errno_from_fs)
}

/// Offset-advancing read on `open`: serialises with other offset-using
/// operations via [`OpenFile::lock_position`] across the read and update.
async fn p1_read_open_file<StorageImpl: crate::Storage>(
    namespace: &Namespace<StorageImpl>,
    open: &OpenFile<FsDescriptor>,
    capacity: usize,
) -> Result<Bytes, i32> {
    let grant = p1_grant(open.node())?;
    let mut position = open.lock_position().await;
    let offset = position.get();
    let bytes = wasi_fs::read(namespace, grant, offset, capacity)
        .await
        .map_err(p1_errno_from_fs)?;
    position.set(offset.saturating_add(bytes.len() as u64));
    Ok(bytes)
}

pub(super) async fn p1_fd_pwrite<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    iovs: u32,
    iovs_len: u32,
    offset: u64,
    nwritten: u32,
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
    let nwritten = GuestAddress::wasm32(nwritten);
    let layout = p1_read_iovs_with_byte_len(&memory, GuestAddress::wasm32(iovs), iovs_len).await?;
    let written = p1_write_file(caller, fd, &memory, &layout, Some(offset)).await?;
    memory.write_u32(nwritten, written).await?;
    Ok(p1::errno::SUCCESS)
}

/// Writes the bytes `layout` names in guest memory to the file `fd`,
/// gathered straight into the filesystem's destination, one chunk at a
/// time: at `at` when
/// given (`fd_pwrite`, which leaves the offset alone), else at the
/// descriptor's offset or, in append mode, at the end of the file, moving
/// the offset past them.
async fn p1_write_file<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    memory: &Preview1AsyncMemory,
    layout: &Preview1IovLayout,
    at: Option<u64>,
) -> Result<u32, P1Stop>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let (open, append) = caller.data().descriptors.with(|descriptors| {
        let Some(Preview1Descriptor::File(file)) = descriptors.get(fd) else {
            return Err(P1Stop::Errno(p1::errno::BADF));
        };
        let append = descriptors.fdflags(fd)? & P1_FDFLAG_APPEND != 0;
        Ok((file.clone(), append))
    })?;
    let namespace = p1_namespace(caller);
    let now_nanos = caller.data().now_nanos();
    let payer = caller.data().instance().storage_payer();
    let result = p1_write_open_file(
        &namespace, &open, append, memory, layout, at, now_nanos, &payer,
    )
    .await;
    if matches!(result, Err(P1Stop::Errno(p1::errno::NOMEM))) {
        caller.data().request_user_memory_oom_kill(
            u64::from(layout.byte_len).max(helios_hal::pmm::PhysFrame::SIZE as u64),
        );
    }
    result
}

/// Writes the bytes `layout` names through the open file description
/// `open`, as [`p1_write_file`] describes; `append` is the description's
/// `APPEND` status flag.
#[expect(
    clippy::too_many_arguments,
    reason = "threads explicit namespace, guest memory, iov layout, clock, and storage payer alongside open-file state"
)]
async fn p1_write_open_file<StorageImpl: crate::Storage>(
    namespace: &Namespace<StorageImpl>,
    open: &OpenFile<FsDescriptor>,
    append: bool,
    memory: &Preview1AsyncMemory,
    layout: &Preview1IovLayout,
    at: Option<u64>,
    now_nanos: u64,
    payer: &crate::StoragePayer,
) -> Result<u32, P1Stop> {
    let mut gather = Preview1Gather::new(memory, layout)?;
    let file =
        wasi_fs::writable_file(namespace, p1_grant(open.node())?).map_err(p1_errno_from_fs)?;
    let mut resolved = ResolvedFileChunks {
        file: &file,
        now_nanos,
        payer,
    };
    match at {
        Some(at) => {
            let (_end, written) =
                p1_write_gathered(memory, &mut gather, WritePosition::At(at), &mut resolved)
                    .await?
                    .map_err(p1_errno_from_fs)?;
            Ok(written)
        }
        None => {
            let mut position = open.lock_position().await;
            let write_position = if append {
                WritePosition::End
            } else {
                WritePosition::At(position.get())
            };
            let (end, written) =
                p1_write_gathered(memory, &mut gather, write_position, &mut resolved)
                    .await?
                    .map_err(p1_errno_from_fs)?;
            // After an append the offset is the end of the file the write
            // reached, which another writer may have moved meanwhile. Every
            // descriptor sharing the open file description sees it.
            position.set(end);
            Ok(written)
        }
    }
}

/// A resolved file as what a gathered write lands in: each chunk goes
/// straight from guest memory into the file system's own destination.
struct ResolvedFileChunks<'file, 'namespace, StorageImpl: crate::Storage> {
    file: &'file crate::vfs::Resolved<'namespace, StorageImpl>,
    now_nanos: u64,
    payer: &'file crate::StoragePayer,
}

impl<StorageImpl: crate::Storage> Preview1ChunkedFile for ResolvedFileChunks<'_, '_, StorageImpl> {
    type Refusal = fs_types::ErrorCode;

    async fn land(
        &mut self,
        memory: &Preview1AsyncMemory,
        gather: &mut Preview1Gather,
        position: WritePosition,
        len: usize,
    ) -> Result<Result<ChunkLanded, fs_types::ErrorCode>, GuestAccessError> {
        // The chunk's pages are brought in before the write is staged, so
        // waiting on swap holds up this write and never the file; each
        // round checks them again in the poll that fills it.
        gather.bring_in(memory, len).await?;
        let write = match wasi_fs::prepare_resolved_write(
            self.file,
            position,
            len,
            self.now_nanos,
            self.payer,
        )
        .await
        {
            Ok(write) => write,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let landed = gather.submit_staged(memory, write).await?;
        let landed = match landed {
            Ok(landed) => {
                if landed.len > 0
                    && let Some(cache) = self.file.page_cache()
                    && cache.has_cached_or_in_flight()
                {
                    let meta = match self.file.open() {
                        Some(handle) => {
                            helios_hal::fs::FileSystem::stat_handle(self.file.fs(), handle)
                                .await
                                .ok()
                        }
                        None => helios_hal::fs::FileSystem::stat(self.file.fs(), self.file.path())
                            .await
                            .ok(),
                    };
                    if let Some(meta) = meta {
                        cache.invalidate_range(
                            crate::FileCacheKey::new(meta.id.device, meta.id.inode),
                            landed.offset,
                            landed.len as u64,
                        );
                    }
                }
                Ok(landed)
            }
            Err(error) => Err(error),
        };
        Ok(landed.map_err(wasi_fs::fs_error_code).and_then(|landed| {
            Ok(ChunkLanded {
                end: landed.end().ok_or(fs_types::ErrorCode::Overflow)?,
                len: landed.len,
            })
        }))
    }
}

pub(super) async fn p1_fd_readdir<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    buf: u32,
    buf_len: u32,
    cookie: u64,
    bufused: u32,
) -> Result<i32, P1Stop>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let (buf, bufused) = (GuestAddress::wasm32(buf), GuestAddress::wasm32(bufused));
    let Some(descriptor) = caller
        .data()
        .descriptors
        .with(|descriptors| p1_fs_descriptor(descriptors.get(fd)).cloned())
    else {
        return Ok(p1::errno::BADF);
    };
    let namespace = p1_namespace(caller);
    let directory = p1_grant(&descriptor)?;
    let entries = match wasi_fs::read_directory(&namespace, directory).await {
        Ok(entries) => entries,
        Err(error) => return Ok(p1_errno_from_fs(error)),
    };
    let Some(memory) = p1_async_memory(caller) else {
        return Ok(p1::errno::FAULT);
    };
    let records = p1_fd_readdir_records(&entries, buf_len, cookie)?;
    memory.write_bytes(buf, &records).await?;
    let used = u32::try_from(records.len()).map_err(|_| P1Stop::Errno(p1::errno::OVERFLOW))?;
    memory.write_u32(bufused, used).await?;
    Ok(p1::errno::SUCCESS)
}

/// The size of a preview1 `dirent` header.
const P1_DIRENT_BYTES: usize = 24;

/// The `dirent` records of `entries` from `cookie` on, each header followed
/// by its name, cut off at `buf_len` bytes: what `fd_readdir` copies to the
/// guest's buffer.
///
/// Preview 1 callers (`wasi-libc` `readdir`) read `bufused < buf_len` as
/// end-of-directory, so whenever another entry exists the remaining bytes of
/// `buf` must be filled, truncating the `dirent` header itself when fewer than
/// `P1_DIRENT_BYTES` remain.
pub(super) fn p1_fd_readdir_records(
    entries: &[helios_hal::fs::DirEntry],
    buf_len: u32,
    cookie: u64,
) -> Result<Vec<u8>, i32> {
    let start_index = usize::try_from(cookie).map_err(|_| p1::errno::OVERFLOW)?;
    let capacity = buf_len as usize;
    let mut records = Vec::new();
    for (index, entry) in entries.iter().enumerate().skip(start_index) {
        let used = records.len();
        if used >= capacity {
            break;
        }
        let next = u64::try_from(index + 1).map_err(|_| p1::errno::OVERFLOW)?;
        let name = entry.name.as_bytes();
        // The header is `d_next`, `d_ino`, `d_namlen`, `d_type` and 3 padding bytes.
        let mut header = [0_u8; P1_DIRENT_BYTES];
        header[0..8].copy_from_slice(&next.to_le_bytes());
        header[8..16].copy_from_slice(&entry.inode.to_le_bytes());
        header[16..20]
            .copy_from_slice(&u32::try_from(name.len()).unwrap_or(u32::MAX).to_le_bytes());
        header[20] = p1_filetype_from_descriptor_type(wasi_fs::descriptor_type_from_node_kind(
            wasi_fs::node_kind(entry.kind),
        ));
        let header_copied = (capacity - used).min(P1_DIRENT_BYTES);
        records.extend_from_slice(&header[..header_copied]);
        if header_copied < P1_DIRENT_BYTES {
            break;
        }
        let copied = (capacity - records.len()).min(name.len());
        records.extend_from_slice(&name[..copied]);
        if copied < name.len() {
            break;
        }
    }
    Ok(records)
}

pub(super) fn p1_fd_renumber<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    from: i32,
    to: i32,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    caller.data_mut().descriptors.renumber(from, to)
}

pub(super) async fn p1_fd_seek<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    offset: i64,
    whence: u8,
    new_offset: u32,
) -> Result<i32, P1Stop>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let file = match caller
        .data()
        .descriptors
        .with(|descriptors| match descriptors.get(fd) {
            Some(Preview1Descriptor::File(file)) => Ok(file.clone()),
            Some(_) => Err(p1::errno::SPIPE),
            None => Err(p1::errno::BADF),
        }) {
        Ok(file) => file,
        Err(errno) => return Ok(errno),
    };
    let namespace = p1_namespace(caller);
    let next = match p1_seek_open_file(&namespace, &file, offset, whence).await {
        Ok(next) => next,
        Err(errno) => return Ok(errno),
    };
    let Some(memory) = p1_async_memory(caller) else {
        return Ok(p1::errno::FAULT);
    };
    memory
        .write_u64(GuestAddress::wasm32(new_offset), next)
        .await?;
    Ok(p1::errno::SUCCESS)
}

/// Seeks `open` under its position lock so concurrent reads, writes and seeks
/// never observe or clobber an in-flight offset update.
async fn p1_seek_open_file<StorageImpl: crate::Storage>(
    namespace: &Namespace<StorageImpl>,
    open: &OpenFile<FsDescriptor>,
    offset: i64,
    whence: u8,
) -> Result<u64, i32> {
    if whence > 2 {
        return Err(p1::errno::INVAL);
    }
    let mut position = open.lock_position().await;
    let base = match whence {
        0 => 0,
        1 => position.get(),
        2 => match wasi_fs::stat_descriptor(namespace, open.node()).await {
            Ok(metadata) => metadata.size,
            Err(error) => return Err(p1_errno_from_fs(error)),
        },
        _ => unreachable!("validated whence <= 2"),
    };
    let next = if offset >= 0 {
        base.checked_add(offset as u64)
    } else {
        base.checked_sub(offset.unsigned_abs())
    }
    .ok_or(p1::errno::INVAL)?;
    position.set(next);
    Ok(next)
}

/// Reads `open`'s current offset after any in-flight offset update completes.
async fn p1_tell_open_file(open: &OpenFile<FsDescriptor>) -> u64 {
    open.lock_position().await.get()
}

pub(super) async fn p1_fd_tell<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    offset_out: u32,
) -> Result<i32, P1Stop>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let file = match caller
        .data()
        .descriptors
        .with(|descriptors| match descriptors.get(fd) {
            Some(Preview1Descriptor::File(file)) => Ok(file.clone()),
            Some(_) => Err(p1::errno::SPIPE),
            None => Err(p1::errno::BADF),
        }) {
        Ok(file) => file,
        Err(errno) => return Ok(errno),
    };
    let offset = p1_tell_open_file(&file).await;
    let Some(memory) = p1_async_memory(caller) else {
        return Ok(p1::errno::FAULT);
    };
    memory
        .write_u64(GuestAddress::wasm32(offset_out), offset)
        .await?;
    Ok(p1::errno::SUCCESS)
}

#[derive(Clone, Copy)]
pub(super) struct PathOpenArgs {
    pub(super) fd: i32,
    pub(super) dirflags: u32,
    pub(super) path: u32,
    pub(super) path_len: u32,
    pub(super) oflags: u16,
    pub(super) rights: u64,
    pub(super) fdflags: u16,
    pub(super) opened_fd: u32,
}

pub(super) struct ResolvedPathOpen {
    pub(super) base: FsDescriptor,
    pub(super) path: String,
    pub(super) path_flags: fs_types::PathFlags,
    pub(super) open_flags: fs_types::OpenFlags,
    pub(super) descriptor_flags: FsDescriptorFlags,
    pub(super) fdflags: u16,
    pub(super) opened_fd: u32,
}

pub(super) async fn p1_path_open<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    args: PathOpenArgs,
) -> Result<i32, P1Stop>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let PathOpenArgs {
        fd,
        dirflags,
        path,
        path_len,
        oflags,
        rights,
        fdflags,
        opened_fd,
    } = args;
    let Some(memory) = p1_async_memory(caller) else {
        return Ok(p1::errno::FAULT);
    };
    let path = memory
        .read_path(GuestAddress::wasm32(path), path_len)
        .await?;
    let (base, path) = match caller.data().resolve_preview1_open_base(fd, &path) {
        Ok(resolved) => resolved,
        Err(errno) => return Ok(errno),
    };
    let path_flags = p1_path_flags(dirflags);
    let open_flags = p1_open_flags(oflags);
    if !p1_file_fdflags_supported(fdflags) {
        return Ok(p1::errno::INVAL);
    }
    let descriptor_flags = p1_open_descriptor_flags(&base, open_flags, rights, fdflags);
    p1_path_open_resolved(
        caller,
        &memory,
        ResolvedPathOpen {
            base,
            path,
            path_flags,
            open_flags,
            descriptor_flags,
            fdflags,
            opened_fd,
        },
    )
    .await
}

pub(super) async fn p1_path_open_resolved<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    memory: &Preview1AsyncMemory,
    open: ResolvedPathOpen,
) -> Result<i32, P1Stop>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let ResolvedPathOpen {
        base,
        path,
        path_flags,
        open_flags,
        descriptor_flags,
        fdflags,
        opened_fd,
    } = open;
    match p1_open_null_device(&base, &path, open_flags) {
        Ok(true) => {
            let fd = match caller
                .data_mut()
                .descriptors
                .insert(Preview1Descriptor::NullDevice)
            {
                Ok(fd) => fd,
                Err(errno) => return Ok(errno),
            };
            memory
                .write_u32(GuestAddress::wasm32(opened_fd), fd)
                .await?;
            return Ok(p1::errno::SUCCESS);
        }
        Ok(false) => {}
        Err(errno) => return Ok(errno),
    }
    let opened = match p1_open_descriptor_resolved(
        caller,
        &base,
        path_flags,
        &path,
        open_flags,
        descriptor_flags,
    )
    .await
    {
        Ok(descriptor) => descriptor,
        Err(errno) => return Ok(errno),
    };
    let fd = match caller.data_mut().descriptors.insert_with_fdflags(
        Preview1Descriptor::File(OpenFile::new(opened)),
        false,
        fdflags,
    ) {
        Ok(fd) => fd,
        Err(errno) => return Ok(errno),
    };
    memory
        .write_u32(GuestAddress::wasm32(opened_fd), fd)
        .await?;
    Ok(p1::errno::SUCCESS)
}

pub(super) fn p1_open_null_device(
    base: &FsDescriptor,
    path: &str,
    open_flags: fs_types::OpenFlags,
) -> Result<bool, i32> {
    let absolute =
        crate::resolve_child_path(&base.path, path).map_err(p1_errno_from_component_path)?;
    if absolute != WASIX_NULL_DEVICE_PATH {
        return Ok(false);
    }
    if open_flags.contains(fs_types::OpenFlags::DIRECTORY) {
        return Err(p1::errno::NOTDIR);
    }
    if open_flags.contains(fs_types::OpenFlags::CREATE)
        && open_flags.contains(fs_types::OpenFlags::EXCLUSIVE)
    {
        return Err(p1::errno::EXIST);
    }
    Ok(true)
}

pub(super) async fn p1_open_descriptor_resolved<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    base: &FsDescriptor,
    path_flags: fs_types::PathFlags,
    path: &str,
    open_flags: fs_types::OpenFlags,
    descriptor_flags: FsDescriptorFlags,
) -> Result<FsDescriptor, i32>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let base = p1_grant(base)?;
    let namespace = p1_namespace(caller);
    let now_nanos = caller.data().now_nanos();
    let payer = caller.data().instance().storage_payer();
    wasi_fs::open_at(
        &namespace,
        base,
        path_flags,
        path,
        open_flags,
        descriptor_flags,
        now_nanos,
        &payer,
    )
    .await
    .map_err(p1_errno_from_fs)
}

pub(super) async fn p1_path_create_directory<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    path: u32,
    path_len: u32,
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
    let path = memory
        .read_path(GuestAddress::wasm32(path), path_len)
        .await?;
    Ok(p1_path_create_directory_at(caller, fd, &path).await)
}

async fn p1_path_create_directory_at<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    path: &str,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let (base, path, _) = match caller.data().resolve_preview1_path(fd, path) {
        Ok(resolved) => resolved,
        Err(errno) => return errno,
    };
    let namespace = p1_namespace(caller);
    let now_nanos = caller.data().now_nanos();
    let payer = caller.data().instance().storage_payer();
    let granted = match p1_grant(&base) {
        Ok(granted) => granted,
        Err(errno) => return errno,
    };
    wasi_fs::create_directory_at(&namespace, granted, &path, now_nanos, &payer)
        .await
        .map_or_else(p1_errno_from_fs, |()| p1::errno::SUCCESS)
}

pub(super) async fn p1_path_filestat_get<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    flags: u32,
    path: u32,
    path_len: u32,
    stat: u32,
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
    let stat = GuestAddress::wasm32(stat);
    let path = memory
        .read_path(GuestAddress::wasm32(path), path_len)
        .await?;
    let (identity, stat_value) = caller.data().stat_preview1_path(fd, flags, &path).await?;
    p1_write_filestat(caller, stat, identity, stat_value).await
}

#[expect(
    clippy::too_many_arguments,
    reason = "the parameter list is the guest ABI of this call, so grouping it would hide the contract and break the one-to-one match with the linker registration"
)]
pub(super) async fn p1_path_filestat_set_times<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    flags: u32,
    path: u32,
    path_len: u32,
    atim: u64,
    mtim: u64,
    fstflags: u16,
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
    let path = memory
        .read_path(GuestAddress::wasm32(path), path_len)
        .await?;
    Ok(p1_path_filestat_set_times_at(
        caller,
        fd,
        p1_path_flags(flags),
        &path,
        atim,
        mtim,
        fstflags,
    )
    .await)
}

async fn p1_path_filestat_set_times_at<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    path_flags: fs_types::PathFlags,
    path: &str,
    atim: u64,
    mtim: u64,
    fstflags: u16,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    caller
        .data()
        .set_preview1_path_times(fd, path_flags, path, atim, mtim, fstflags)
        .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "the parameter list is the guest ABI of this call, so grouping it would hide the contract and break the one-to-one match with the linker registration"
)]
pub(super) async fn p1_path_link<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    old_fd: i32,
    _old_flags: u32,
    old_path: u32,
    old_path_len: u32,
    new_fd: i32,
    new_path: u32,
    new_path_len: u32,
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
    let old_path = memory
        .read_path(GuestAddress::wasm32(old_path), old_path_len)
        .await?;
    let new_path = memory
        .read_path(GuestAddress::wasm32(new_path), new_path_len)
        .await?;
    Ok(p1_path_link_at(caller, old_fd, &old_path, new_fd, &new_path).await)
}

async fn p1_path_link_at<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    old_fd: i32,
    old_path: &str,
    new_fd: i32,
    new_path: &str,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let status = caller.data().require_hardlink_authority();
    if status != p1::errno::SUCCESS {
        return status;
    }
    let (source_base, old_path, _) = match caller.data().resolve_preview1_path(old_fd, old_path) {
        Ok(resolved) => resolved,
        Err(errno) => return errno,
    };
    let (destination_base, new_path, _) =
        match caller.data().resolve_preview1_path(new_fd, new_path) {
            Ok(resolved) => resolved,
            Err(errno) => return errno,
        };
    let namespace = p1_namespace(caller);
    let now_nanos = caller.data().now_nanos();
    let payer = caller.data().instance().storage_payer();
    let link = match p1_grant(&source_base).and_then(|source| {
        source
            .alias_into(p1_grant(&destination_base)?)
            .map_err(p1_errno_from_fs)
    }) {
        Ok(link) => link,
        Err(errno) => return errno,
    };
    wasi_fs::link_at(&namespace, link, &old_path, &new_path, now_nanos, &payer)
        .await
        .map_or_else(p1_errno_from_fs, |()| p1::errno::SUCCESS)
}

pub(super) async fn p1_path_readlink<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    path: u32,
    path_len: u32,
    buf: u32,
    buf_len: u32,
    bufused: u32,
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
    let path = memory
        .read_path(GuestAddress::wasm32(path), path_len)
        .await?;
    let status = caller.data().require_symlink_read_authority();
    if status != p1::errno::SUCCESS {
        return Ok(status);
    }
    let (base, path, _) = match caller.data().resolve_preview1_path(fd, &path) {
        Ok(resolved) => resolved,
        Err(errno) => return Ok(errno),
    };
    let namespace = p1_namespace(caller);
    let base = match p1_grant(&base) {
        Ok(base) => base,
        Err(errno) => return Ok(errno),
    };
    let target = match wasi_fs::readlink_at(&namespace, base, &path).await {
        Ok(target) => target,
        Err(error) => return Ok(p1_errno_from_fs(error)),
    };
    let bytes = target.as_bytes();
    let copied = (buf_len as usize).min(bytes.len());
    memory
        .write_bytes(GuestAddress::wasm32(buf), &bytes[..copied])
        .await?;
    let copied = u32::try_from(copied).map_err(|_| P1Stop::Errno(p1::errno::OVERFLOW))?;
    memory
        .write_u32(GuestAddress::wasm32(bufused), copied)
        .await?;
    Ok(p1::errno::SUCCESS)
}

pub(super) async fn p1_path_remove_directory<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    path: u32,
    path_len: u32,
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
    let path = memory
        .read_path(GuestAddress::wasm32(path), path_len)
        .await?;
    Ok(p1_path_remove_directory_at(caller, fd, &path).await)
}

async fn p1_path_remove_directory_at<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    path: &str,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let (base, path, _) = match caller.data().resolve_preview1_path(fd, path) {
        Ok(resolved) => resolved,
        Err(errno) => return errno,
    };
    let namespace = p1_namespace(caller);
    let payer = caller.data().instance().storage_payer();
    let granted = match p1_grant(&base) {
        Ok(granted) => granted,
        Err(errno) => return errno,
    };
    wasi_fs::remove_directory_at(
        &namespace,
        granted,
        &path,
        caller.data().now_nanos(),
        &payer,
    )
    .await
    .map_or_else(p1_errno_from_fs, |()| p1::errno::SUCCESS)
}

pub(super) async fn p1_path_rename<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    old_fd: i32,
    old_path: u32,
    old_path_len: u32,
    new_fd: i32,
    new_path: u32,
    new_path_len: u32,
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
    let old_path = memory
        .read_path(GuestAddress::wasm32(old_path), old_path_len)
        .await?;
    let new_path = memory
        .read_path(GuestAddress::wasm32(new_path), new_path_len)
        .await?;
    Ok(p1_path_rename_at(caller, old_fd, &old_path, new_fd, &new_path).await)
}

async fn p1_path_rename_at<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    old_fd: i32,
    old_path: &str,
    new_fd: i32,
    new_path: &str,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let (source_base, old_path, _) = match caller.data().resolve_preview1_path(old_fd, old_path) {
        Ok(resolved) => resolved,
        Err(errno) => return errno,
    };
    let (destination_base, new_path, _) =
        match caller.data().resolve_preview1_path(new_fd, new_path) {
            Ok(resolved) => resolved,
            Err(errno) => return errno,
        };
    let namespace = p1_namespace(caller);
    let now_nanos = caller.data().now_nanos();
    let payer = caller.data().instance().storage_payer();
    let rename = match p1_grant(&source_base).and_then(|source| {
        source
            .alias_into(p1_grant(&destination_base)?)
            .and_then(|alias| alias.removing_source())
            .map_err(p1_errno_from_fs)
    }) {
        Ok(rename) => rename,
        Err(errno) => return errno,
    };
    wasi_fs::rename_at(&namespace, rename, &old_path, &new_path, now_nanos, &payer)
        .await
        .map_or_else(p1_errno_from_fs, |()| p1::errno::SUCCESS)
}

pub(super) async fn p1_path_symlink<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    old_path: u32,
    old_path_len: u32,
    fd: i32,
    new_path: u32,
    new_path_len: u32,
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
    let target = memory
        .read_path(GuestAddress::wasm32(old_path), old_path_len)
        .await?;
    let new_path = memory
        .read_path(GuestAddress::wasm32(new_path), new_path_len)
        .await?;
    Ok(p1_path_symlink_at(caller, &target, fd, &new_path).await)
}

async fn p1_path_symlink_at<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    target: &str,
    fd: i32,
    new_path: &str,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let status = caller.data().require_symlink_create_authority();
    if status != p1::errno::SUCCESS {
        return status;
    }
    let (base, new_path, _) = match caller.data().resolve_preview1_path(fd, new_path) {
        Ok(resolved) => resolved,
        Err(errno) => return errno,
    };
    let namespace = p1_namespace(caller);
    let now_nanos = caller.data().now_nanos();
    let payer = caller.data().instance().storage_payer();
    let granted = match p1_grant(&base) {
        Ok(granted) => granted,
        Err(errno) => return errno,
    };
    wasi_fs::symlink_at(&namespace, granted, target, &new_path, now_nanos, &payer)
        .await
        .map_or_else(p1_errno_from_fs, |()| p1::errno::SUCCESS)
}

pub(super) async fn p1_path_unlink_file<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    path: u32,
    path_len: u32,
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
    let path = memory
        .read_path(GuestAddress::wasm32(path), path_len)
        .await?;
    Ok(p1_path_unlink_file_at(caller, fd, &path).await)
}

async fn p1_path_unlink_file_at<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    path: &str,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let (base, path, _) = match caller.data().resolve_preview1_path(fd, path) {
        Ok(resolved) => resolved,
        Err(errno) => return errno,
    };
    let namespace = p1_namespace(caller);
    let payer = caller.data().instance().storage_payer();
    let granted = match p1_grant(&base) {
        Ok(granted) => granted,
        Err(errno) => return errno,
    };
    wasi_fs::unlink_file_at(
        &namespace,
        granted,
        &path,
        caller.data().now_nanos(),
        &payer,
    )
    .await
    .map_or_else(p1_errno_from_fs, |()| p1::errno::SUCCESS)
}

/// How much console input one stdin readiness probe pulls into the carry.
const P1_STDIN_PROBE_CAPACITY: u32 = 4096;

/// `eventrwflags`: the read end of the descriptor has hung up.
const P1_EVENT_FD_READWRITE_HANGUP: u16 = 1;

/// One decoded `poll_oneoff` subscription.
enum P1Subscription {
    /// A deadline in `clock_id`'s timebase.
    Clock {
        userdata: u64,
        monotonic: bool,
        deadline_nanos: u64,
    },
    Fd {
        userdata: u64,
        event_type: u8,
        fd: i32,
    },
    /// Malformed subscription. It is reported immediately, like `POLLNVAL`.
    Failed {
        userdata: u64,
        event_type: u8,
        error: u16,
    },
}

/// One event that `poll_oneoff` will hand back to the guest.
struct P1ReadyEvent {
    userdata: u64,
    error: u16,
    event_type: u8,
    nbytes: u64,
    fd_flags: u16,
}

/// `poll_oneoff` is `select`: block until at least one subscription is ready
/// or the earliest clock deadline expires, then report only what is ready.
///
/// The previous implementation walked the subscriptions sequentially, slept
/// the full duration of every clock subscription regardless of whether a
/// descriptor had become ready, and emitted an event for every subscription
/// whether or not it was ready. A guest polling "socket readable, or 5s
/// timeout" therefore always waited the whole 5 seconds, and then could not
/// tell which of the two events had actually fired.
pub(super) async fn p1_poll_oneoff<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    subscriptions: u32,
    events: u32,
    nsubscriptions: u32,
    nevents: u32,
) -> Result<i32, P1Stop>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    if nsubscriptions == 0 {
        return Ok(p1::errno::INVAL);
    }
    let Some(memory) = p1_async_memory(caller) else {
        return Ok(p1::errno::FAULT);
    };

    let (monotonic_now, system_now) =
        (caller.data().now_nanos(), caller.data().system_time_nanos());
    let max_subscriptions = p1_subscription_limit(caller.data().descriptors.limit());
    let parsed = p1_read_subscriptions(
        &memory,
        GuestAddress::wasm32(subscriptions),
        nsubscriptions,
        max_subscriptions,
        monotonic_now,
        system_now,
    )
    .await?;

    let ready = loop {
        // Arm every subscribed descriptor before testing any of them: a
        // waiter's notification generation is sampled when it is built,
        // so a byte landing between a descriptor's probe and its waiter's
        // creation would be invisible to the parked wait.
        let mut wait = P1WaitSet::new();
        for subscription in &parsed {
            if let P1Subscription::Fd { fd, event_type, .. } = subscription {
                p1_add_wait_target(caller.data(), *fd, *event_type, &mut wait);
            }
        }

        // Descriptor readiness is the only part of a pass that awaits, so
        // it is resolved here and the pass itself stays a pure function of
        // the subscriptions, their readiness and the two clocks.
        let mut readiness = Vec::with_capacity(parsed.len());
        for subscription in &parsed {
            readiness.push(match subscription {
                P1Subscription::Fd { fd, event_type, .. } => {
                    p1_descriptor_readiness(caller, *fd, *event_type).await
                }
                P1Subscription::Clock { .. } | P1Subscription::Failed { .. } => {
                    Ok(P1Readiness::Pending)
                }
            });
        }
        let pass = p1_poll_pass(
            &parsed,
            &readiness,
            caller.data().now_nanos(),
            caller.data().system_time_nanos(),
        );

        if !pass.ready.is_empty() {
            break pass.ready;
        }
        if caller.data().has_deliverable_catch() {
            return Ok(p1::errno::INTR);
        }

        // Nothing is ready and no deadline has expired: sleep until one
        // of the armed descriptors makes progress, a caught signal arrives,
        // or the earliest deadline arrives.
        let timer = caller.data().timer();
        let signals = caller.data().signals();
        let active_handlers = caller.data().active_signal_handlers;
        if p1_wait_step(&timer, &mut wait, pass.earliest, &signals, active_handlers).await {
            return Ok(p1::errno::INTR);
        }
    };

    // The wait above awaited, so the guest's pages are checked again here,
    // in the poll that writes the events. Each record keeps the padding
    // between its fields as the guest had it.
    let event_size = P1_EVENT_SIZE as usize;
    memory
        .with_write_slot(
            GuestAddress::wasm32(events),
            ready.len() * event_size,
            |mut slot| {
                for (index, event) in ready.iter().enumerate() {
                    let base = index * event_size;
                    slot.write_at(base, &event.userdata.to_le_bytes());
                    slot.write_at(base + 8, &event.error.to_le_bytes());
                    slot.write_at(base + 10, &[event.event_type]);
                    slot.write_at(base + 16, &event.nbytes.to_le_bytes());
                    slot.write_at(base + 24, &event.fd_flags.to_le_bytes());
                }
            },
        )
        .await?;
    // Every event of `ready` is reported, and `ready` is bounded by the
    // subscriptions the guest passed, which fit a `u32`.
    let event_count = u32::try_from(ready.len()).map_err(|_| P1Stop::Errno(p1::errno::OVERFLOW))?;
    memory
        .write_u32(GuestAddress::wasm32(nevents), event_count)
        .await?;
    Ok(p1::errno::SUCCESS)
}

/// What one evaluation of a `poll_oneoff` subscription set found.
struct P1PollPass {
    /// The events to hand back to the guest; the call returns once this is
    /// not empty.
    ready: Vec<P1ReadyEvent>,
    /// The time left until the earliest clock deadline that has not elapsed,
    /// which bounds the next sleep; `None` when no clock is pending.
    earliest: Option<Duration>,
}

/// One pass of the `poll_oneoff` wait loop over `subscriptions`.
///
/// `readiness` is index-aligned with `subscriptions` and holds the probed
/// readiness of every `Fd` subscription (the other kinds ignore their
/// entry); `monotonic_now` and `system_now` are the two clocks a `Clock`
/// subscription is judged against.
fn p1_poll_pass(
    subscriptions: &[P1Subscription],
    readiness: &[Result<P1Readiness, i32>],
    monotonic_now: u64,
    system_now: u64,
) -> P1PollPass {
    let mut pass = P1PollPass {
        ready: Vec::new(),
        earliest: None,
    };
    for (subscription, readiness) in subscriptions.iter().zip(readiness) {
        match subscription {
            P1Subscription::Failed {
                userdata,
                event_type,
                error,
            } => pass.ready.push(P1ReadyEvent {
                userdata: *userdata,
                error: *error,
                event_type: *event_type,
                nbytes: 0,
                fd_flags: 0,
            }),
            P1Subscription::Fd {
                userdata,
                event_type,
                ..
            } => {
                if let Some(event) = p1_fd_event(*userdata, *event_type, *readiness) {
                    pass.ready.push(event);
                }
            }
            P1Subscription::Clock {
                userdata,
                monotonic,
                deadline_nanos,
            } => {
                let now = if *monotonic {
                    monotonic_now
                } else {
                    system_now
                };
                match p1_clock_progress(*userdata, *deadline_nanos, now) {
                    P1ClockProgress::Elapsed(event) => pass.ready.push(event),
                    P1ClockProgress::Waiting(remaining) => {
                        pass.earliest = Some(
                            pass.earliest
                                .map_or(remaining, |current| current.min(remaining)),
                        );
                    }
                }
            }
        }
    }
    pass
}

/// Whether a clock subscription's deadline has arrived.
enum P1ClockProgress {
    Elapsed(P1ReadyEvent),
    Waiting(Duration),
}

/// Turn a descriptor's readiness into an event, or nothing when it would
/// still block.
///
/// Returning `None` for `Pending` is what makes `poll_oneoff` behave like
/// `select`: only subscriptions that are actually ready are reported, so the
/// guest can tell which of its subscriptions fired.
fn p1_fd_event(
    userdata: u64,
    event_type: u8,
    readiness: Result<P1Readiness, i32>,
) -> Option<P1ReadyEvent> {
    match readiness {
        Ok(readiness) if !readiness.is_ready() => None,
        Ok(readiness) => Some(P1ReadyEvent {
            userdata,
            error: p1::errno::SUCCESS as u16,
            event_type,
            nbytes: readiness.bytes(),
            fd_flags: if readiness.is_hangup() {
                P1_EVENT_FD_READWRITE_HANGUP
            } else {
                0
            },
        }),
        Err(errno) => Some(P1ReadyEvent {
            userdata,
            error: errno as u16,
            event_type,
            nbytes: 0,
            fd_flags: 0,
        }),
    }
}

/// Evaluate a clock subscription against the current time in its timebase.
///
/// A deadline that already passed — including a zero timeout — is ready on
/// the first pass, which is what makes a zero-timeout `poll_oneoff` a
/// non-blocking readiness snapshot.
fn p1_clock_progress(userdata: u64, deadline_nanos: u64, now: u64) -> P1ClockProgress {
    if now >= deadline_nanos {
        return P1ClockProgress::Elapsed(P1ReadyEvent {
            userdata,
            error: p1::errno::SUCCESS as u16,
            event_type: P1_EVENTTYPE_CLOCK,
            nbytes: 0,
            fd_flags: 0,
        });
    }
    P1ClockProgress::Waiting(Duration::from_nanos(deadline_nanos - now))
}

/// The most subscriptions one `poll_oneoff` takes for a process whose
/// descriptor table admits `limit` descriptors. Linux `poll` refuses an
/// `nfds` above `RLIMIT_NOFILE` with `EINVAL`, and wasi-libc's `poll` turns
/// each `pollfd` into at most two subscriptions (read and write) plus one
/// clock for the timeout.
fn p1_subscription_limit(limit: DescriptorLimit) -> usize {
    limit.get().saturating_mul(2).saturating_add(1)
}

/// Decodes the `nsubscriptions` subscriptions at `subscriptions`, anchoring
/// clock timeouts at `monotonic_now` / `system_now`. A count above
/// `max_subscriptions` is `EINVAL`, and the array must lie inside `memory`;
/// both are checked before anything is collected for it.
async fn p1_read_subscriptions(
    memory: &Preview1AsyncMemory,
    subscriptions: GuestAddress,
    nsubscriptions: u32,
    max_subscriptions: usize,
    monotonic_now: u64,
    system_now: u64,
) -> Result<Vec<P1Subscription>, P1Stop> {
    if nsubscriptions as usize > max_subscriptions {
        return Err(P1Stop::Errno(p1::errno::INVAL));
    }
    let mut parsed = Vec::with_capacity(nsubscriptions as usize);
    for index in 0..nsubscriptions {
        let subscription_ptr =
            subscriptions.offset(u64::from(index) * u64::from(P1_SUBSCRIPTION_SIZE));
        let userdata = memory.read_u64(subscription_ptr).await?;
        let event_type = memory.read_u8(subscription_ptr.offset(8)).await?;
        parsed.push(match event_type {
            P1_EVENTTYPE_CLOCK => {
                let clock_id = memory.read_u32(subscription_ptr.offset(16)).await?;
                let timeout = memory.read_u64(subscription_ptr.offset(24)).await?;
                let flags = memory.read_u16(subscription_ptr.offset(40)).await?;
                if !matches!(clock_id, 0 | 1) {
                    P1Subscription::Failed {
                        userdata,
                        event_type,
                        error: p1::errno::INVAL as u16,
                    }
                } else {
                    let monotonic = clock_id == 1;
                    let now = if monotonic { monotonic_now } else { system_now };
                    // Relative timeouts are anchored once, here, so a
                    // subscription cannot restart its countdown every time
                    // the wait loop re-probes.
                    let deadline_nanos = if flags & P1_SUBSCRIPTION_CLOCK_ABSTIME != 0 {
                        timeout
                    } else {
                        now.saturating_add(timeout)
                    };
                    P1Subscription::Clock {
                        userdata,
                        monotonic,
                        deadline_nanos,
                    }
                }
            }
            P1_EVENTTYPE_FD_READ | P1_EVENTTYPE_FD_WRITE => {
                let fd = memory.read_u32(subscription_ptr.offset(16)).await? as i32;
                P1Subscription::Fd {
                    userdata,
                    event_type,
                    fd,
                }
            }
            _ => P1Subscription::Failed {
                userdata,
                event_type,
                error: p1::errno::INVAL as u16,
            },
        });
    }
    Ok(parsed)
}

pub(super) async fn p1_finish_async_call<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    answer: Result<i32, P1Stop>,
) -> wasmtime::Result<i32>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let errno = p1_reply(answer)?;
    wasix_deliver_pending_signals(caller).await?;
    Ok(errno)
}

pub(super) async fn p1_finish_errno_call<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    errno: i32,
) -> wasmtime::Result<i32>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    wasix_deliver_pending_signals(caller).await?;
    Ok(errno)
}

pub(super) fn p1_caller_export<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    name: &str,
) -> Option<wasmtime::Extern>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    if let Some(export) = caller.get_export(name) {
        return Some(export);
    }
    if let Some(instance) = caller.data().guest_instance {
        return instance.get_export(&mut *caller, name);
    }
    #[cfg(test)]
    {
        caller
            .data()
            .test_exports
            .iter()
            .find(|(export_name, _)| export_name.as_ref() == name)
            .map(|(_, export)| export.clone())
    }
    #[cfg(not(test))]
    None
}

pub(super) fn p1_store_export<CpuImpl, Net, StorageImpl, VsockImpl>(
    store: &mut wasmtime::Store<Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    name: &str,
) -> Option<wasmtime::Extern>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    if let Some(instance) = store.data().guest_instance {
        return instance.get_export(&mut *store, name);
    }
    #[cfg(test)]
    {
        store
            .data()
            .test_exports
            .iter()
            .find(|(export_name, _)| export_name.as_ref() == name)
            .map(|(_, export)| export.clone())
    }
    #[cfg(not(test))]
    None
}

fn missing_catch_fallback_stop(
    signal: helios_unix::Signal,
    thread_directed: bool,
) -> Option<wasmtime::Error> {
    match signal.default_action() {
        helios_unix::DefaultSignalAction::Ignore | helios_unix::DefaultSignalAction::Continue => {
            None
        }
        helios_unix::DefaultSignalAction::Terminate
        | helios_unix::DefaultSignalAction::CoreDump
        | helios_unix::DefaultSignalAction::Stop => {
            if thread_directed {
                Some(wasmtime::Error::new(WasixThreadSignalExit {
                    signal: signal.raw(),
                }))
            } else {
                Some(wasmtime::Error::new(Preview1SignalExit {
                    signal: signal.raw(),
                }))
            }
        }
    }
}

/// Delivers pending signals at a host-call safe point when asyncify is idle,
/// invoking the registered `callback_signal` export `(i32) -> ()` for caught
/// signals and stopping the thread or process on fatal ones.
pub(super) async fn wasix_deliver_pending_signals<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
) -> wasmtime::Result<()>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    if !caller.data().asyncify.is_idle() {
        if let Some(stop) = caller.data().signals().owed_stop() {
            return Err(stop);
        }
        return Ok(());
    }
    while caller.data().asyncify.is_idle() {
        let signals = caller.data().signals();
        let active = caller.data().active_signal_handlers;
        match signals.take_next_delivery(active) {
            None => return Ok(()),
            Some(WasixPendingDelivery::ThreadEnded) => {
                return Err(wasmtime::Error::new(WasixThreadEnded));
            }
            Some(WasixPendingDelivery::TerminateThread(signal)) => {
                return Err(wasmtime::Error::new(WasixThreadSignalExit { signal }));
            }
            Some(WasixPendingDelivery::TerminateProcess(signal)) => {
                return Err(wasmtime::Error::new(Preview1SignalExit { signal }));
            }
            Some(WasixPendingDelivery::Catch {
                signal,
                callback,
                thread_directed,
            }) => {
                let handler = p1_caller_export(caller, &callback)
                    .and_then(wasmtime::Extern::into_func)
                    .and_then(|func| func.typed::<i32, ()>(&mut *caller).ok());
                if let Some(handler) = handler {
                    caller.data_mut().active_signal_handlers.insert(signal);
                    let outcome = handler
                        .call_async(&mut *caller, i32::from(signal.raw()))
                        .await;
                    caller.data_mut().active_signal_handlers.remove(signal);
                    outcome?;
                } else if let Some(stop) = missing_catch_fallback_stop(signal, thread_directed) {
                    return Err(stop);
                }
            }
        }
    }
    Ok(())
}

/// Delivers pending signals on `store` after a top-level guest export returns
/// cleanly with asyncify idle.
pub(super) async fn wasix_deliver_pending_signals_on_store<CpuImpl, Net, StorageImpl, VsockImpl>(
    store: &mut wasmtime::Store<Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    interrupts: &StoreInterrupts<CpuImpl>,
) -> wasmtime::Result<()>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    while store.data().asyncify.is_idle() {
        let signals = store.data().signals();
        let active = store.data().active_signal_handlers;
        match signals.take_next_delivery(active) {
            None => return Ok(()),
            Some(WasixPendingDelivery::ThreadEnded) => {
                return Err(wasmtime::Error::new(WasixThreadEnded));
            }
            Some(WasixPendingDelivery::TerminateThread(signal)) => {
                return Err(wasmtime::Error::new(WasixThreadSignalExit { signal }));
            }
            Some(WasixPendingDelivery::TerminateProcess(signal)) => {
                return Err(wasmtime::Error::new(Preview1SignalExit { signal }));
            }
            Some(WasixPendingDelivery::Catch {
                signal,
                callback,
                thread_directed,
            }) => {
                let handler = p1_store_export(store, &callback)
                    .and_then(wasmtime::Extern::into_func)
                    .and_then(|func| func.typed::<i32, ()>(&mut *store).ok());
                if let Some(handler) = handler {
                    store.data_mut().active_signal_handlers.insert(signal);
                    let turns = store.data().guest_turns();
                    let outcome = interrupts
                        .drive(
                            turns.drive(handler.call_async(&mut *store, i32::from(signal.raw()))),
                        )
                        .await;
                    store.data_mut().active_signal_handlers.remove(signal);
                    outcome?;
                } else if let Some(stop) = missing_catch_fallback_stop(signal, thread_directed) {
                    return Err(stop);
                }
            }
        }
    }
    Ok(())
}

pub(super) async fn p1_proc_raise<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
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
    if let Some(signal) = helios_unix::Signal::from_standard(signal as u8) {
        caller.data().signal_state.raise(signal);
    }
    wasix_deliver_pending_signals(caller).await?;
    Ok(p1::errno::SUCCESS)
}

pub(super) fn p1_errno_from_wasmtime_error(error: &wasmtime::Error) -> i32 {
    error
        .downcast_ref::<ProgramExecError>()
        .map_or(p1::errno::IO, p1_errno_from_program_exec_error)
}

pub(super) fn p1_errno_from_program_exec_error(error: &ProgramExecError) -> i32 {
    if matches!(
        error.detail,
        ProgramExecErrorDetail::GuestMemoryAccessOutOfBounds
            | ProgramExecErrorDetail::GuestMemoryAccessOverflow
            | ProgramExecErrorDetail::InvalidProgramPathEncoding
    ) {
        return p1::errno::FAULT;
    }
    match error.kind {
        ProgramExecErrorKind::InvalidBinary
        | ProgramExecErrorKind::MissingEntry
        | ProgramExecErrorKind::UnsupportedImport
        | ProgramExecErrorKind::InvalidSignature
        | ProgramExecErrorKind::InvalidHint => p1::errno::NOENT,
        ProgramExecErrorKind::InvalidPath => p1::errno::INVAL,
        ProgramExecErrorKind::PermissionDenied => p1::errno::NOTCAPABLE,
        ProgramExecErrorKind::OutOfMemory => p1::errno::NOMEM,
        ProgramExecErrorKind::Unavailable => p1::errno::NOTSUP,
        ProgramExecErrorKind::Internal | ProgramExecErrorKind::Io => p1::errno::IO,
        ProgramExecErrorKind::NotFound => p1::errno::NOENT,
    }
}

pub(super) async fn p1_sock_accept<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    fdflags: i32,
    fd_out: u32,
) -> Result<i32, P1Stop>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let accepted_fd = match p1_sock_accepted_fd(caller, fd, fdflags).await {
        Ok(accepted_fd) => accepted_fd,
        Err(errno) => return Ok(errno),
    };
    // The accept awaited, so the guest's page is checked again as it is
    // written. A descriptor the guest never learned of is closed again.
    let written = match p1_async_memory(caller) {
        Some(memory) => memory
            .write_u32(GuestAddress::wasm32(fd_out), accepted_fd)
            .await
            .map_err(P1Stop::from),
        None => Err(P1Stop::Errno(p1::errno::FAULT)),
    };
    if written.is_err() {
        let _ = caller.data_mut().descriptors.close(accepted_fd as i32);
    }
    written.map(|()| p1::errno::SUCCESS)
}

/// Accepts a connection on the listening socket `fd` and installs it as a
/// descriptor, whose number it answers.
async fn p1_sock_accepted_fd<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    fdflags: i32,
) -> Result<u32, i32>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let fdflags = match u16::try_from(fdflags) {
        Ok(fdflags) if p1_socket_fdflags_supported(fdflags) => fdflags,
        _ => return Err(p1::errno::INVAL),
    };
    let status = caller.data().require_tcp_authority();
    if status != p1::errno::SUCCESS {
        return Err(status);
    }
    let (listener, family) =
        caller
            .data()
            .descriptors
            .with(|descriptors| match descriptors.get(fd) {
                Some(Preview1Descriptor::Socket(socket)) => match socket.tcp_state() {
                    Some(UnixTcpSocket::Listening {
                        listener, family, ..
                    }) => Ok((listener.id(), family)),
                    _ => Err(p1::errno::INVAL),
                },
                Some(_) => Err(p1::errno::NOTSOCK),
                None => Err(p1::errno::BADF),
            })?;
    let Some(service) = caller.data().runtime_state.network_service() else {
        return Err(p1::errno::NETDOWN);
    };
    let timeout = if p1_fdflags_nonblocking(fdflags) {
        0
    } else {
        u64::MAX
    };
    let accepted = service
        .tcp_accept(listener, timeout)
        .await
        .map_err(|error| p1_errno_from_tcp_error_for_fdflags(error, fdflags))?;
    let descriptor = Preview1Descriptor::Socket(UnixSocket::from_tcp(UnixTcpSocket::Connected {
        family,
        stream: OwnedTcpStream::new(crate::UnixNetwork::new(service.clone()), accepted.stream),
        peer_address: accepted.address,
        peer_port: accepted.port,
        options: unix_socket_options::<Net, VsockImpl>(),
    }));
    caller
        .data_mut()
        .descriptors
        .insert_with_fdflags(descriptor, false, fdflags)
}

pub(super) fn p1_connected_tcp_stream<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
) -> Result<Net::TcpStream, i32>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    caller
        .data()
        .descriptors
        .with(|descriptors| match descriptors.get(fd) {
            Some(Preview1Descriptor::Socket(socket)) => match socket.tcp_state() {
                Some(UnixTcpSocket::Connected { stream, .. }) => Ok(stream.id()),
                _ => Err(p1::errno::INVAL),
            },
            Some(_) => Err(p1::errno::NOTSOCK),
            None => Err(p1::errno::BADF),
        })
}

pub(super) async fn p1_sock_recv<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    ri_data: u32,
    ri_data_len: u32,
    _ri_flags: u16,
    ro_datalen: u32,
    ro_flags: u32,
) -> Result<i32, P1Stop>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let started = caller
        .data()
        .runtime_state
        .profiling_enabled()
        .then(|| caller.data().cpu.now().ticks());
    let result = p1_sock_recv_inner(
        caller,
        fd,
        ri_data,
        ri_data_len,
        _ri_flags,
        ro_datalen,
        ro_flags,
    )
    .await;
    if let Some(started) = started {
        p1_record_kernel_profile(caller.data(), "sock_recv", started);
    }
    result
}

pub(super) async fn p1_sock_recv_inner<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    ri_data: u32,
    ri_data_len: u32,
    _ri_flags: u16,
    ro_datalen: u32,
    ro_flags: u32,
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
    let (ri_data, ro_datalen, ro_flags) = (
        GuestAddress::wasm32(ri_data),
        GuestAddress::wasm32(ro_datalen),
        GuestAddress::wasm32(ro_flags),
    );
    let iovs_started = p1_kernel_profile_start(caller.data());
    let layout = p1_read_iovs_with_byte_len(&memory, ri_data, ri_data_len).await?;
    p1_record_optional_kernel_profile(caller.data(), "sock_recv_iovs", iovs_started);
    let capacity = layout.byte_len;
    let fdflags = caller.data().descriptors.fdflags(fd)?;
    enum RecvTarget<Net: ComponentHostNetwork, VsockImpl: crate::ComponentVsockService> {
        Pair,
        Tcp(UnixSocket<Net, VsockImpl>),
    }
    let target = match caller
        .data()
        .descriptors
        .with(|descriptors| match descriptors.get(fd) {
            Some(Preview1Descriptor::Socket(socket)) if socket.is_pair() => Ok(RecvTarget::Pair),
            Some(Preview1Descriptor::Socket(socket)) => match socket.tcp_state() {
                Some(UnixTcpSocket::Connected { .. } | UnixTcpSocket::Connecting { .. }) => {
                    Ok(RecvTarget::Tcp(socket.clone()))
                }
                Some(UnixTcpSocket::Unconnected { .. }) if socket.pending_error() != 0 => {
                    Ok(RecvTarget::Tcp(socket.clone()))
                }
                _ => Err(p1::errno::INVAL),
            },
            Some(_) => Err(p1::errno::NOTSOCK),
            None => Err(p1::errno::BADF),
        }) {
        Ok(target) => target,
        Err(errno) => return Ok(errno),
    };
    let socket = match target {
        RecvTarget::Pair => {
            let bytes = caller
                .data_mut()
                .recv_socket_pair(
                    fd,
                    capacity as usize,
                    p1_fdflags_nonblocking(fdflags),
                    false,
                )
                .await?;
            return p1_write_received(&memory, &layout.iovs, &bytes, ro_datalen, ro_flags).await;
        }
        RecvTarget::Tcp(socket) => socket,
    };
    let status = caller.data().require_tcp_authority();
    if status != p1::errno::SUCCESS {
        return Ok(status);
    }
    let Some(service) = caller.data().runtime_state.network_service() else {
        return Ok(p1::errno::NETDOWN);
    };
    let (stream, options) = match wasix_resolve_connected_tcp(&socket, &service).await {
        Ok(resolved) => resolved,
        Err(errno) => return Ok(errno),
    };
    let timeout = wasix_effective_socket_timeout(options.time(SocketTime::ReceiveTimeout), fdflags);
    // The stack copies straight out of its receive queue into the guest's
    // buffers, on this call's own poll, each page checked present in the
    // step that writes it.
    let ranges = memory.iov_ranges(&layout.iovs)?;
    let mut buffer = memory.tcp_receive_buffer(&ranges);
    let service_started = p1_kernel_profile_start(caller.data());
    let received = p1_tcp_received(service.tcp_read_into(stream, &mut buffer, timeout).await);
    p1_record_optional_kernel_profile(caller.data(), "sock_recv_tcp_read", service_started);
    let received = match received? {
        Ok(received) => received,
        Err(error) => {
            let errno = p1_errno_from_tcp_error_for_fdflags(error, fdflags);
            if errno == p1::errno::AGAIN {
                caller.data().descriptors.with(|descriptors| {
                    if let Some(Preview1Descriptor::Socket(socket)) = descriptors.get(fd) {
                        socket.note_read_drained();
                    }
                });
            }
            return Ok(errno);
        }
    };
    let write_started = p1_kernel_profile_start(caller.data());
    memory.write_u32(ro_datalen, received).await?;
    memory.write_u16(ro_flags, 0).await?;
    p1_record_optional_kernel_profile(caller.data(), "sock_recv_write_iovs", write_started);
    Ok(p1::errno::SUCCESS)
}

/// The byte count a read into a guest's registered buffer delivered, or
/// the stream's error for the caller to answer with its errno; a buffer
/// page that could not come back from swap traps the guest.
pub(super) fn p1_tcp_received(
    read: Result<crate::TcpReadInto, crate::TcpError>,
) -> Result<Result<u32, crate::TcpError>, P1Stop> {
    let received = match read {
        Ok(crate::TcpReadInto::Data(received)) => received,
        Ok(crate::TcpReadInto::Eof) => 0,
        Ok(crate::TcpReadInto::PageLost(error)) => return Err(P1Stop::Trap(error)),
        Err(error) => return Ok(Err(error)),
    };
    // The buffer's capacity is the iovecs' sum, which fits a `u32`.
    Ok(Ok(u32::try_from(received).expect(
        "a TCP read delivers no more than its buffer, whose length fits a u32",
    )))
}

/// Hands a receive's `bytes` to the guest: scattered over its buffers, the
/// count in `ro_datalen`, and no message flags.
pub(super) async fn p1_write_received(
    memory: &Preview1AsyncMemory,
    iovs: &[(u32, u32)],
    bytes: &[u8],
    ro_datalen: GuestAddress,
    ro_flags: GuestAddress,
) -> Result<i32, P1Stop> {
    memory
        .write_iovs_from_bytes(iovs, bytes, ro_datalen)
        .await?;
    memory.write_u16(ro_flags, 0).await?;
    Ok(p1::errno::SUCCESS)
}

pub(super) async fn p1_sock_send<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    si_data: u32,
    si_data_len: u32,
    _si_flags: u16,
    so_datalen: u32,
) -> Result<i32, P1Stop>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let started = caller
        .data()
        .runtime_state
        .profiling_enabled()
        .then(|| caller.data().cpu.now().ticks());
    let result = p1_sock_send_inner(caller, fd, si_data, si_data_len, _si_flags, so_datalen).await;
    if let Some(started) = started {
        p1_record_kernel_profile(caller.data(), "sock_send", started);
    }
    result
}

pub(super) async fn p1_sock_send_inner<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    si_data: u32,
    si_data_len: u32,
    _si_flags: u16,
    so_datalen: u32,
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
    let (si_data, so_datalen) = (
        GuestAddress::wasm32(si_data),
        GuestAddress::wasm32(so_datalen),
    );
    let layout = p1_read_iovs_with_byte_len(&memory, si_data, si_data_len).await?;
    let mut gather = Preview1Gather::new(&memory, &layout)?;
    let descriptor = caller.data().descriptors.get_cloned(fd);
    if let Some(Preview1Descriptor::Socket(socket)) = &descriptor
        && let Some(writer) = socket.pair_writer()
    {
        let fdflags = caller.data().descriptors.fdflags(fd)?;
        let mut stream = Preview1SocketpairStream {
            writer: &writer,
            fdflags,
        };
        let written = p1_send_gathered(&memory, &mut gather, &mut stream).await?;
        memory.write_u32(so_datalen, written).await?;
        return Ok(p1::errno::SUCCESS);
    }
    let Some(socket) = (match &descriptor {
        Some(Preview1Descriptor::Socket(socket)) => match socket.tcp_state() {
            Some(UnixTcpSocket::Connected { .. } | UnixTcpSocket::Connecting { .. }) => {
                Some(socket.clone())
            }
            Some(UnixTcpSocket::Unconnected { .. }) if socket.pending_error() != 0 => {
                Some(socket.clone())
            }
            _ => None,
        },
        _ => None,
    }) else {
        return Ok(p1_connected_tcp_stream(caller, fd)
            .err()
            .unwrap_or(p1::errno::INVAL));
    };
    let status = caller.data().require_tcp_authority();
    if status != p1::errno::SUCCESS {
        return Ok(status);
    }
    let Some(service) = caller.data().runtime_state.network_service() else {
        return Ok(p1::errno::NETDOWN);
    };
    let (stream_id, options) = match wasix_resolve_connected_tcp(&socket, &service).await {
        Ok(resolved) => resolved,
        Err(errno) => return Ok(errno),
    };
    let fdflags = caller.data().descriptors.fdflags(fd)?;
    let timeout = wasix_effective_socket_timeout(options.time(SocketTime::SendTimeout), fdflags);
    let mut stream = Preview1TcpStream {
        service: &service,
        stream: stream_id,
        timeout,
        fdflags,
        sent: 0,
    };
    let written = p1_send_gathered(&memory, &mut gather, &mut stream).await?;
    memory.write_u32(so_datalen, written).await?;
    Ok(p1::errno::SUCCESS)
}

pub(super) async fn p1_sock_shutdown<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    how: u8,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    if how == 0 || how & !P1_SDFLAGS_SUPPORTED != 0 {
        return p1::errno::INVAL;
    }
    let descriptor = caller.data().descriptors.get_cloned(fd);
    match descriptor {
        Some(Preview1Descriptor::Socket(socket)) => {
            if let Some(tcp) = socket.tcp_state() {
                if !matches!(tcp, UnixTcpSocket::Connected { .. }) {
                    return p1::errno::INVAL;
                }
                let status = caller.data().require_tcp_authority();
                if status != p1::errno::SUCCESS {
                    return status;
                }
                if caller.data().runtime_state.network_service().is_none() {
                    return p1::errno::NETDOWN;
                }
                // Replacing the state drops this socket's handle, and the
                // stream is retired once the last duplicate is gone.
                socket
                    .with_tcp_mut(|slot| {
                        if !matches!(slot, UnixTcpSocket::Connected { .. }) {
                            return p1::errno::INVAL;
                        }
                        let options = *slot.options();
                        *slot = UnixTcpSocket::Unconnected {
                            family: slot.family(),
                            options,
                        };
                        p1::errno::SUCCESS
                    })
                    .unwrap_or(p1::errno::INVAL)
            } else if let Some(udp) = socket.udp_state() {
                if !matches!(udp, UnixUdpSocket::Bound { .. }) {
                    return p1::errno::INVAL;
                }
                let status = caller.data().require_udp_authority();
                if status != p1::errno::SUCCESS {
                    return status;
                }
                if caller.data().runtime_state.network_service().is_none() {
                    return p1::errno::NETDOWN;
                }
                // Replacing the state drops this socket's handle, and the
                // socket is retired once the last duplicate is gone.
                socket
                    .with_udp_mut(|slot| {
                        if !matches!(slot, UnixUdpSocket::Bound { .. }) {
                            return p1::errno::INVAL;
                        }
                        let options = *slot.options();
                        *slot = UnixUdpSocket::Unbound {
                            family: slot.family(),
                            options,
                        };
                        p1::errno::SUCCESS
                    })
                    .unwrap_or(p1::errno::INVAL)
            } else if let Some((reader, writer)) = socket.pair_ends() {
                if how & P1_SDFLAGS_RD != 0 {
                    reader.close();
                }
                if how & P1_SDFLAGS_WR != 0 {
                    writer.close();
                }
                p1::errno::SUCCESS
            } else {
                p1::errno::INVAL
            }
        }
        Some(_) => p1::errno::NOTSOCK,
        None => p1::errno::BADF,
    }
}

pub(super) fn p1_environment_strings<CpuImpl, Net, StorageImpl, VsockImpl>(
    store: &Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>,
) -> Vec<String>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    store
        .environment
        .iter()
        .map(|(name, value)| {
            let mut entry = String::with_capacity(name.len() + value.len() + 1);
            entry.push_str(name);
            entry.push('=');
            entry.push_str(value);
            entry
        })
        .collect()
}

/// A socketpair's writer half, which a gathered send copies directly from
/// guest memory into the peer channel's ring buffer.
pub(super) struct Preview1SocketpairStream<'a> {
    pub(super) writer: &'a crate::ByteWriter,
    pub(super) fdflags: u16,
}

impl Preview1ChunkedStream for Preview1SocketpairStream<'_> {
    async fn send(
        &mut self,
        memory: &Preview1AsyncMemory,
        gather: &mut Preview1Gather,
        len: usize,
    ) -> Result<Result<usize, i32>, GuestAccessError> {
        if len == 0 {
            return Ok(match self.writer.try_write_slice(&[]) {
                crate::TryWriteSlice::Written(0) => Ok(0),
                crate::TryWriteSlice::Written(n) => Ok(n),
                crate::TryWriteSlice::Full => Err(p1::errno::AGAIN),
                crate::TryWriteSlice::Closed => Err(p1::errno::IO),
            });
        }
        let nonblocking = p1_fdflags_nonblocking(self.fdflags);
        let mut written = 0usize;
        while written < len {
            let step = len - written;
            gather.bring_in(memory, step).await?;
            match self
                .writer
                .try_write_with(step, |dst| gather.fill_present(memory, dst))
            {
                crate::TryWriteSlice::Written(n) => {
                    written += n;
                    if nonblocking && n < step {
                        break;
                    }
                }
                crate::TryWriteSlice::Full => {
                    if nonblocking {
                        return Ok(if written > 0 {
                            Ok(written)
                        } else {
                            Err(p1::errno::AGAIN)
                        });
                    }
                    self.writer.writable().await;
                }
                crate::TryWriteSlice::Closed => {
                    return Ok(if written > 0 {
                        Ok(written)
                    } else {
                        Err(p1::errno::IO)
                    });
                }
            }
        }
        Ok(Ok(written))
    }
}

/// A connected TCP stream, which a gathered send takes one chunk at a time
/// straight from guest memory into transmit memory.
///
/// Each chunk brings its guest pages in and copies them into transmit memory
/// in the same poll so no page can leave between the check and the copy. If
/// transmit memory is short right now (so the fill closure did not run and
/// `gather` was not advanced), the single chunk is staged once so
/// `tcp_write_some` can wait for transmit space across polls. Once at least
/// one byte has been queued, subsequent chunks never block on a full send
/// queue or short transmit memory so partial progress is always returned to
/// the caller rather than discarded on timeout or `EAGAIN`.
pub(super) struct Preview1TcpStream<'a, Net: crate::ComponentNetworkService> {
    pub(super) service: &'a Net,
    pub(super) stream: Net::TcpStream,
    pub(super) timeout: u64,
    pub(super) fdflags: u16,
    pub(super) sent: usize,
}

impl<Net: crate::ComponentNetworkService> Preview1ChunkedStream for Preview1TcpStream<'_, Net> {
    async fn send(
        &mut self,
        memory: &Preview1AsyncMemory,
        gather: &mut Preview1Gather,
        len: usize,
    ) -> Result<Result<usize, i32>, GuestAccessError> {
        let effective_timeout = if self.sent > 0 { 0 } else { self.timeout };
        let written = if len == 0 {
            self.service
                .tcp_write_some_bytes(self.stream, Bytes::new(), effective_timeout)
                .await
        } else {
            gather.bring_in(memory, len).await?;
            match self
                .service
                .tcp_payload(len, |piece| gather.fill_present(memory, piece))
            {
                Ok(payload) => {
                    self.service
                        .tcp_write_some_bytes(self.stream, payload, effective_timeout)
                        .await
                }
                Err(error)
                    if matches!(
                        error.detail,
                        crate::NetworkErrorDetail::TransmitMemoryReplenishing
                            | crate::NetworkErrorDetail::TransmitMemoryExhausted
                    ) =>
                {
                    if effective_timeout == 0 {
                        Err(crate::TcpError {
                            kind: crate::TcpErrorKind::Timeout,
                            detail: crate::NetworkErrorDetail::TcpWriteTimeout,
                        })
                    } else {
                        let chunk = gather.next_chunk(memory).await?.unwrap_or_default();
                        let pieces = self.service.tcp_bytes_pieces(Bytes::from(chunk));
                        self.service
                            .tcp_write_some(self.stream, pieces, effective_timeout)
                            .await
                    }
                }
                Err(error) => Err(error),
            }
        };
        if let Ok(count) = written {
            self.sent += count;
        }
        Ok(written.map_err(|error| p1_errno_from_tcp_error_for_fdflags(error, self.fdflags)))
    }
}

/// Write one chunk to stdout/stderr, respecting the descriptor's
/// blocking mode.
///
/// A serial or trace route takes the bytes inside `route_output`. A child
/// pipe is bounded: a blocking descriptor waits for the parent to drain,
/// a non-blocking one reports `EAGAIN` and keeps its bytes. A reader that
/// has gone away is not an error — the bytes go nowhere, exactly like a
/// POSIX write to a closed pipe with SIGPIPE suppressed.
async fn p1_write_stdio<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    stream: crate::ComponentOutputStreamKind,
    bytes: &[u8],
    nonblocking: bool,
) -> Result<u32, i32>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let written = u32::try_from(bytes.len()).map_err(|_| p1::errno::OVERFLOW)?;
    let serial = caller.data().write_serial;
    let mut placed = 0;
    let writer = loop {
        // Armed before the offer so a transmit release that lands
        // between the two is not lost.
        let wait = serial.wait_for_debug_serial_output_ready();
        match caller.data().route_output(stream, &bytes[placed..]) {
            RoutedOutput::Child(writer) => break writer,
            RoutedOutput::Local(taken) => {
                placed += taken;
                if placed == bytes.len() {
                    return Ok(written);
                }
                // The debug UART is owned by another processor right
                // now. A non-blocking descriptor reports what it did
                // place; a blocking one waits on the console's transmit
                // signal and offers the rest.
                if taken == 0 {
                    if nonblocking {
                        // POSIX: a non-blocking write that placed
                        // nothing reports `EAGAIN` and keeps its bytes;
                        // one that placed some reports what it placed.
                        return if placed == 0 {
                            Err(p1::errno::AGAIN)
                        } else {
                            u32::try_from(placed).map_err(|_| p1::errno::OVERFLOW)
                        };
                    }
                    wait.await;
                }
            }
        }
    };
    if nonblocking {
        match writer.try_write_slice(bytes) {
            crate::TryWriteSlice::Written(_) | crate::TryWriteSlice::Closed => {}
            crate::TryWriteSlice::Full => return Err(p1::errno::AGAIN),
        }
    } else {
        let _: Result<(), crate::ClosedPeer> = writer.write_slice(bytes).await;
    }
    Ok(written)
}

/// Where one chunk of guest stdio went.
///
/// A kernel-served sink reports how many bytes it took, because the
/// debug UART it may be is owned by one processor at a time (#103) and
/// takes a guest stream a line at a time. A child pipe hands back its
/// writer for the caller to push through outside the store borrow.
pub(super) enum RoutedOutput {
    Local(usize),
    Child(crate::ByteWriter),
}

pub(super) async fn p1_write_descriptor<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    memory: &Preview1AsyncMemory,
    layout: &Preview1IovLayout,
) -> Result<u32, P1Stop>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    // Every sink takes the guest's bytes gathered, one bounded chunk at a
    // time.
    if caller
        .data()
        .descriptors
        .with(|descriptors| matches!(descriptors.get(fd), Some(Preview1Descriptor::File(_))))
    {
        return p1_write_file(caller, fd, memory, layout, None).await;
    }
    // A descriptor whose sink is a bounded channel blocks the guest while
    // that channel is full, unless the guest asked for non-blocking IO —
    // then it gets `EAGAIN` and keeps its bytes, as POSIX requires.
    let nonblocking = caller
        .data()
        .descriptors
        .fdflags(fd)
        .is_ok_and(p1_fdflags_nonblocking);
    // Direct zero-allocation ring copy for pipes and child-routed stdio.
    let direct_channel = match caller.data().descriptors.get_cloned(fd) {
        Some(Preview1Descriptor::PipeWrite { writer, .. }) => Some((writer, false)),
        Some(Preview1Descriptor::Stdout) => caller
            .data()
            .output_mode
            .child_writer(crate::ComponentOutputStreamKind::Stdout)
            .map(|writer| (writer, true)),
        Some(Preview1Descriptor::Stderr) => caller
            .data()
            .output_mode
            .child_writer(crate::ComponentOutputStreamKind::Stderr)
            .map(|writer| (writer, true)),
        _ => None,
    };
    if let Some((writer, ignore_closed)) = direct_channel {
        return p1_write_channel_from_iovs(memory, layout, &writer, nonblocking, ignore_closed)
            .await;
    }
    let mut gather = Preview1Gather::new(memory, layout)?;
    let mut written = 0_u32;
    // An empty write still reaches the sink once.
    loop {
        let chunk = gather.next_chunk(memory).await?.unwrap_or_default();
        let taken = match p1_write_sink_chunk(caller, fd, &chunk, nonblocking).await {
            Ok(taken) => taken,
            // What an earlier chunk wrote stands; the guest meets the
            // refusal on its next call.
            Err(_) if written > 0 => break,
            Err(errno) => return Err(P1Stop::Errno(errno)),
        };
        // A count above `u32::MAX` cannot arise: the iovecs' sum fits it.
        written += taken;
        if gather.remaining() == 0 || (taken as usize) < chunk.len() {
            break;
        }
    }
    Ok(written)
}

/// Copies gathered guest iovecs directly into `writer`'s ring buffer without
/// allocating an intermediate `Vec` or `Bytes` chunk.
async fn p1_write_channel_from_iovs(
    memory: &Preview1AsyncMemory,
    layout: &Preview1IovLayout,
    writer: &crate::ByteWriter,
    nonblocking: bool,
    ignore_closed: bool,
) -> Result<u32, P1Stop> {
    let mut gather = Preview1Gather::new(memory, layout)?;
    if gather.remaining() == 0 {
        if matches!(writer.try_write_slice(&[]), crate::TryWriteSlice::Closed) && !ignore_closed {
            return Err(P1Stop::Errno(p1::errno::IO));
        }
        return Ok(0);
    }
    let mut written = 0_u32;
    while gather.remaining() > 0 {
        let step = gather.remaining().min(GUEST_IO_CHUNK_BYTES);
        gather.bring_in(memory, step).await?;
        match writer.try_write_with(step, |dst| gather.fill_present(memory, dst)) {
            crate::TryWriteSlice::Written(n) => {
                written += n as u32;
                if nonblocking && n < step {
                    break;
                }
            }
            crate::TryWriteSlice::Full => {
                if nonblocking {
                    if written > 0 {
                        break;
                    }
                    return Err(P1Stop::Errno(p1::errno::AGAIN));
                }
                writer.writable().await;
            }
            crate::TryWriteSlice::Closed => {
                if ignore_closed {
                    return Ok(layout.byte_len);
                }
                if written > 0 {
                    break;
                }
                return Err(P1Stop::Errno(p1::errno::IO));
            }
        }
    }
    Ok(written)
}

/// One chunk of a gathered write to the non-file descriptor `fd`, and how
/// many of its bytes the sink took.
async fn p1_write_sink_chunk<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    bytes: &[u8],
    nonblocking: bool,
) -> Result<u32, i32>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    match caller.data().descriptors.get_cloned(fd) {
        Some(Preview1Descriptor::Stdout) => {
            p1_write_stdio(
                caller,
                crate::ComponentOutputStreamKind::Stdout,
                bytes,
                nonblocking,
            )
            .await
        }
        Some(Preview1Descriptor::Stderr) => {
            p1_write_stdio(
                caller,
                crate::ComponentOutputStreamKind::Stderr,
                bytes,
                nonblocking,
            )
            .await
        }
        Some(Preview1Descriptor::PipeWrite { writer, .. }) => {
            if nonblocking {
                match writer.try_write_slice(bytes) {
                    crate::TryWriteSlice::Written(n) => {
                        return u32::try_from(n).map_err(|_| p1::errno::OVERFLOW);
                    }
                    crate::TryWriteSlice::Full => return Err(p1::errno::AGAIN),
                    crate::TryWriteSlice::Closed => return Err(p1::errno::IO),
                }
            }
            writer.write_slice(bytes).await.map_err(|_| p1::errno::IO)?;
            u32::try_from(bytes.len()).map_err(|_| p1::errno::OVERFLOW)
        }
        Some(Preview1Descriptor::Event(event)) => {
            if bytes.len() != 8 {
                return Err(p1::errno::INVAL);
            }
            let increment = u64::from_le_bytes(
                bytes
                    .try_into()
                    .unwrap_or_else(|_| panic!("eventfd write length was checked")),
            );
            event.write(increment).map_err(|error| match error {
                helios_unix::EventError::InvalidIncrement => p1::errno::INVAL,
                helios_unix::EventError::WouldBlock => p1::errno::AGAIN,
            })?;
            Ok(8)
        }
        Some(Preview1Descriptor::NullDevice) => {
            u32::try_from(bytes.len()).map_err(|_| p1::errno::OVERFLOW)
        }
        Some(_) => Err(p1::errno::BADF),
        None => Err(p1::errno::BADF),
    }
}

pub(super) async fn p1_read_descriptor<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    fd: i32,
    capacity: u32,
) -> Result<Bytes, i32>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    match caller.data().descriptors.get_cloned(fd) {
        Some(Preview1Descriptor::Stdin { .. }) => {
            Ok(caller.data_mut().read_stdin(fd, capacity).await)
        }
        Some(Preview1Descriptor::PipeRead { reader, .. }) => Ok(reader
            .read_limit(capacity as usize)
            .await
            .unwrap_or_default()),
        Some(Preview1Descriptor::Event(event)) => {
            if capacity < 8 {
                return Err(p1::errno::INVAL);
            }
            Ok(Bytes::copy_from_slice(&event.read().await.to_le_bytes()))
        }
        Some(Preview1Descriptor::NullDevice) => Ok(Bytes::new()),
        Some(Preview1Descriptor::File(file)) => {
            let namespace = p1_namespace(caller);
            p1_read_open_file(&namespace, &file, capacity as usize).await
        }
        Some(_) => Err(p1::errno::BADF),
        None => Err(p1::errno::BADF),
    }
}

pub(super) fn p1_path_flags(flags: u32) -> fs_types::PathFlags {
    let mut result = fs_types::PathFlags::empty();
    if flags & 1 != 0 {
        result |= fs_types::PathFlags::SYMLINK_FOLLOW;
    }
    result
}

pub(super) fn p1_open_flags(flags: u16) -> fs_types::OpenFlags {
    let mut result = fs_types::OpenFlags::empty();
    if flags & 1 != 0 {
        result |= fs_types::OpenFlags::CREATE;
    }
    if flags & 2 != 0 {
        result |= fs_types::OpenFlags::DIRECTORY;
    }
    if flags & 4 != 0 {
        result |= fs_types::OpenFlags::EXCLUSIVE;
    }
    if flags & 8 != 0 {
        result |= fs_types::OpenFlags::TRUNCATE;
    }
    result
}

/// Translates WASI preview1 / WASIX `path_open` rights into kernel
/// [`FsDescriptorFlags`] relative to `base`.
///
/// Preview1 and WASIX libc implementations (`wasi-libc`, Rust's `File::open`)
/// pass a broad `fs_rights_base` mask on `O_RDONLY` opens expecting the host
/// to intersect ambient rights (such as `FD_FILESTAT_SET_TIMES` and `PATH_*`
/// mutation bits) with the base directory's rights. Explicit write intent
/// (`P1_RIGHT_FD_WRITE`, `CREATE`, `TRUNCATE`) is preserved unmasked so
/// opening read-write or mutating through a read-only preopen still fails
/// with `EROFS`.
pub(super) fn p1_open_descriptor_flags(
    base: &FsDescriptor,
    open_flags: fs_types::OpenFlags,
    rights: u64,
    fdflags: u16,
) -> FsDescriptorFlags {
    let explicit_write = rights & P1_RIGHT_FD_WRITE;
    let effective_rights = (rights & p1_node_rights(base)) | explicit_write;
    let mut descriptor_flags = p1_descriptor_flags(effective_rights, fdflags);
    if open_flags.intersects(fs_types::OpenFlags::CREATE | fs_types::OpenFlags::TRUNCATE) {
        descriptor_flags |= FsDescriptorFlags::WRITE;
    }
    descriptor_flags
}

pub(super) fn p1_descriptor_flags(rights: u64, fdflags: u16) -> FsDescriptorFlags {
    let mut flags = FsDescriptorFlags::empty();
    if rights & P1_RIGHT_FD_READ != 0 || rights & P1_RIGHT_FD_READDIR != 0 {
        flags |= FsDescriptorFlags::READ;
    }
    if rights & (P1_RIGHT_FD_WRITE | P1_RIGHT_FD_FILESTAT_SET_SIZE | P1_RIGHT_FD_FILESTAT_SET_TIMES)
        != 0
    {
        flags |= FsDescriptorFlags::WRITE;
    }
    if rights & P1_RIGHT_PATH_MUTATE_MASK != 0 {
        flags |= FsDescriptorFlags::MUTATE_DIRECTORY;
    }
    let _ = fdflags;
    flags
}

pub(super) fn p1_file_fdflags_supported(fdflags: u16) -> bool {
    fdflags & !P1_FILE_FDFLAGS == 0
}

pub(super) fn p1_socket_fdflags_supported(fdflags: u16) -> bool {
    fdflags & !P1_SOCKET_FDFLAGS == 0
}

pub(super) fn p1_fdflags_nonblocking(fdflags: u16) -> bool {
    fdflags & P1_FDFLAG_NONBLOCK != 0
}

/// Writes a preview1 `filestat` record.
///
/// `identity` supplies `st_dev`/`st_ino`: the authority domain is the device
/// (one per mount — bootfs, the 9p host share, synthetic devices) and the
/// local id is the inode. Programs that de-duplicate files by `(dev, ino)` —
/// `cp -r`, `find`, `rsync`, tar — need both to be real and stable, so no
/// field here may be a placeholder zero.
pub(super) async fn p1_write_filestat<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    stat: GuestAddress,
    identity: crate::ObjectIdentity,
    value: fs_types::DescriptorStat,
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
    let atim = value
        .data_access_timestamp
        .map(|datetime| {
            u64::try_from(datetime.seconds)
                .unwrap_or(0)
                .saturating_mul(1_000_000_000)
                .saturating_add(u64::from(datetime.nanoseconds))
        })
        .unwrap_or(0);
    let mtim = value
        .data_modification_timestamp
        .map(|datetime| {
            u64::try_from(datetime.seconds)
                .unwrap_or(0)
                .saturating_mul(1_000_000_000)
                .saturating_add(u64::from(datetime.nanoseconds))
        })
        .unwrap_or(0);
    let ctim = value
        .status_change_timestamp
        .map(|datetime| {
            u64::try_from(datetime.seconds)
                .unwrap_or(0)
                .saturating_mul(1_000_000_000)
                .saturating_add(u64::from(datetime.nanoseconds))
        })
        .unwrap_or(0);
    // The `filestat` record: `dev`, `ino`, the file type (its padding is
    // the guest's own), then `nlink`, `size` and the three times.
    memory
        .with_write_slot(stat, P1_FILESTAT_SIZE, |mut slot| {
            slot.write_at(0, &identity.domain().raw().to_le_bytes());
            slot.write_at(8, &identity.local().to_le_bytes());
            slot.write_at(16, &[p1_filetype_from_descriptor_type(value.type_)]);
            slot.write_at(24, &value.link_count.to_le_bytes());
            slot.write_at(32, &value.size.to_le_bytes());
            slot.write_at(40, &atim.to_le_bytes());
            slot.write_at(48, &mtim.to_le_bytes());
            slot.write_at(56, &ctim.to_le_bytes());
        })
        .await?;
    Ok(p1::errno::SUCCESS)
}

/// The size of a preview1 `filestat` record.
const P1_FILESTAT_SIZE: usize = 64;

pub(super) fn p1_timestamp_from_fstflags(
    fstflags: u16,
    value_flag: u16,
    now_flag: u16,
    value: u64,
    now_nanos: u64,
) -> Option<u64> {
    if fstflags & now_flag != 0 {
        Some(now_nanos)
    } else if fstflags & value_flag != 0 {
        Some(value)
    } else {
        None
    }
}

pub(super) fn p1_errno_from_component_path(error: crate::ComponentFsPathError) -> i32 {
    match error {
        crate::ComponentFsPathError::InvalidBasePath => p1::errno::INVAL,
        crate::ComponentFsPathError::NotPermitted => p1::errno::PERM,
    }
}

/// The proof an operation demands of `descriptor`, or the errno that
/// refuses it.
pub(super) fn p1_grant<K: wasi_fs::Kind, R: wasi_fs::Right>(
    descriptor: &FsDescriptor,
) -> Result<wasi_fs::Granted<'_, K, R>, i32> {
    descriptor.grant().map_err(p1_errno_from_fs)
}

pub(super) fn p1_errno_from_fs(error: fs_types::ErrorCode) -> i32 {
    match error {
        fs_types::ErrorCode::Access => p1::errno::ACCES,
        fs_types::ErrorCode::Already => p1::errno::ALREADY,
        fs_types::ErrorCode::BadDescriptor => p1::errno::BADF,
        fs_types::ErrorCode::Busy => p1::errno::BUSY,
        fs_types::ErrorCode::Deadlock => p1::errno::DEADLK,
        fs_types::ErrorCode::Quota => p1::errno::DQUOT,
        fs_types::ErrorCode::Exist => p1::errno::EXIST,
        fs_types::ErrorCode::FileTooLarge => p1::errno::FBIG,
        fs_types::ErrorCode::IllegalByteSequence => p1::errno::ILSEQ,
        fs_types::ErrorCode::InProgress => p1::errno::INPROGRESS,
        fs_types::ErrorCode::Interrupted => p1::errno::INTR,
        fs_types::ErrorCode::Invalid => p1::errno::INVAL,
        fs_types::ErrorCode::Io | fs_types::ErrorCode::Other(_) => p1::errno::IO,
        fs_types::ErrorCode::IsDirectory => p1::errno::ISDIR,
        fs_types::ErrorCode::Loop => p1::errno::LOOP,
        fs_types::ErrorCode::TooManyLinks => p1::errno::MLINK,
        fs_types::ErrorCode::MessageSize => p1::errno::MSGSIZE,
        fs_types::ErrorCode::NameTooLong => p1::errno::NAMETOOLONG,
        fs_types::ErrorCode::NoDevice => p1::errno::NODEV,
        fs_types::ErrorCode::NoEntry => p1::errno::NOENT,
        fs_types::ErrorCode::NoLock => p1::errno::NOLCK,
        fs_types::ErrorCode::InsufficientMemory => p1::errno::NOMEM,
        fs_types::ErrorCode::InsufficientSpace => p1::errno::NOSPC,
        fs_types::ErrorCode::NotDirectory => p1::errno::NOTDIR,
        fs_types::ErrorCode::NotEmpty => p1::errno::NOTEMPTY,
        fs_types::ErrorCode::NotRecoverable => p1::errno::NOTRECOVERABLE,
        fs_types::ErrorCode::Unsupported => p1::errno::NOTSUP,
        fs_types::ErrorCode::NoTty => p1::errno::NOTTY,
        fs_types::ErrorCode::NoSuchDevice => p1::errno::NXIO,
        fs_types::ErrorCode::Overflow => p1::errno::OVERFLOW,
        fs_types::ErrorCode::NotPermitted => p1::errno::PERM,
        fs_types::ErrorCode::Pipe => p1::errno::PIPE,
        fs_types::ErrorCode::ReadOnly => p1::errno::ROFS,
        fs_types::ErrorCode::InvalidSeek => p1::errno::SPIPE,
        fs_types::ErrorCode::TextFileBusy => p1::errno::TXTBSY,
        fs_types::ErrorCode::CrossDevice => p1::errno::XDEV,
    }
}

pub(super) fn p1_errno_from_dns_error(error: crate::DnsError) -> i32 {
    match error.kind {
        crate::DnsErrorKind::UnresolvedHost => p1::errno::HOSTUNREACH,
        crate::DnsErrorKind::Timeout => p1::errno::TIMEDOUT,
        crate::DnsErrorKind::Unavailable => p1::errno::NETDOWN,
        crate::DnsErrorKind::Internal => p1::errno::IO,
    }
}

pub(super) fn p1_errno_from_tcp_error(error: crate::TcpError) -> i32 {
    match error.detail {
        crate::NetworkErrorDetail::AddressNotAvailable => return p1::errno::ADDRNOTAVAIL,
        crate::NetworkErrorDetail::TcpRemotePortUnreachable
        | crate::NetworkErrorDetail::TcpClosedDuringConnect => return p1::errno::CONNREFUSED,
        crate::NetworkErrorDetail::TcpRemoteNetworkUnreachable => return p1::errno::NETUNREACH,
        crate::NetworkErrorDetail::TcpRemoteHostUnreachable => return p1::errno::HOSTUNREACH,
        crate::NetworkErrorDetail::TcpRemoteCommunicationProhibited => return p1::errno::ACCES,
        crate::NetworkErrorDetail::TcpNoLongerWritable => return p1::errno::PIPE,
        _ => {}
    }
    match error.kind {
        crate::TcpErrorKind::UnresolvedHost => p1::errno::HOSTUNREACH,
        crate::TcpErrorKind::Timeout => p1::errno::TIMEDOUT,
        crate::TcpErrorKind::ConnectionReset => p1::errno::CONNRESET,
        crate::TcpErrorKind::ConnectionAborted => p1::errno::CONNABORTED,
        crate::TcpErrorKind::PermissionDenied => p1::errno::NOTCAPABLE,
        crate::TcpErrorKind::Unavailable => p1::errno::NETDOWN,
        crate::TcpErrorKind::Internal => p1::errno::IO,
    }
}

pub(super) fn p1_errno_from_tcp_error_for_fdflags(error: crate::TcpError, fdflags: u16) -> i32 {
    if p1_fdflags_nonblocking(fdflags) && matches!(error.kind, crate::TcpErrorKind::Timeout) {
        return p1::errno::AGAIN;
    }
    p1_errno_from_tcp_error(error)
}

pub(super) fn p1_errno_from_udp_error(error: crate::UdpError) -> i32 {
    if matches!(error.detail, crate::NetworkErrorDetail::AddressNotAvailable) {
        return p1::errno::ADDRNOTAVAIL;
    }
    match error.kind {
        crate::UdpErrorKind::UnresolvedHost => p1::errno::HOSTUNREACH,
        crate::UdpErrorKind::Unsupported => p1::errno::NOTSUP,
        crate::UdpErrorKind::Timeout => p1::errno::TIMEDOUT,
        crate::UdpErrorKind::PermissionDenied => p1::errno::NOTCAPABLE,
        crate::UdpErrorKind::Unavailable => p1::errno::NETDOWN,
        crate::UdpErrorKind::Internal => p1::errno::IO,
    }
}

pub(super) fn p1_errno_from_udp_error_for_fdflags(error: crate::UdpError, fdflags: u16) -> i32 {
    if p1_fdflags_nonblocking(fdflags) && matches!(error.kind, crate::UdpErrorKind::Timeout) {
        return p1::errno::AGAIN;
    }
    p1_errno_from_udp_error(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn regular_file() -> Preview1Descriptor<crate::test_support::TestNetworkService> {
        Preview1Descriptor::File(OpenFile::new(FsDescriptor {
            path: "/data".into(),
            kind: FsNodeKind::File,
            flags: FsDescriptorFlags::READ,
            identity: None,
            mount: None,
            open: None,
            drm: crate::vfs::DrmAttachment::NONE,
            close_watch: None,
        }))
    }

    /// `path_open(O_TRUNC)` against a preopen that may read and change its
    /// directory but not write file data is refused, whatever rights the
    /// guest asks for, and leaves the file as it was.
    #[test]
    fn path_open_truncate_without_write_authority_leaves_the_file_untouched() {
        use futures_lite::future::block_on;

        let namespace: crate::Namespace<crate::test_support::UnsupportedStorage> =
            crate::Namespace::new(crate::MountTable::new(
                crate::BootFs::new(crate::EmbeddedBootFs::new(&[], &[]), crate::BOOT_DEVICE),
                1,
            ));
        let owner = FsDescriptor {
            path: "/".into(),
            kind: FsNodeKind::Directory,
            flags: FsDescriptorFlags::READ
                | FsDescriptorFlags::WRITE
                | FsDescriptorFlags::MUTATE_DIRECTORY,
            identity: None,
            mount: None,
            open: None,
            drm: crate::vfs::DrmAttachment::NONE,
            close_watch: None,
        };
        let payer = crate::StoragePayer::for_test();
        let file = block_on(wasi_fs::open_at(
            &namespace,
            owner.grant().expect("the owner may read the directory"),
            fs_types::PathFlags::empty(),
            "notes.txt",
            fs_types::OpenFlags::CREATE,
            FsDescriptorFlags::READ | FsDescriptorFlags::WRITE,
            1,
            &payer,
        ))
        .expect("the owner creates the file");
        block_on(wasi_fs::write(
            &namespace,
            file.grant().expect("the owner may write the file"),
            helios_hal::fs::WritePosition::At(0),
            "日本語 한국어".as_bytes(),
            2,
            &payer,
        ))
        .expect("the owner writes the file");

        let preopen = FsDescriptor {
            flags: FsDescriptorFlags::READ | FsDescriptorFlags::MUTATE_DIRECTORY,
            ..owner
        };
        for rights in [P1_RIGHT_FD_READ | P1_RIGHT_FD_WRITE, P1_RIGHT_FD_READ] {
            let opened = block_on(wasi_fs::open_at(
                &namespace,
                preopen.grant().expect("the preopen may be read"),
                fs_types::PathFlags::empty(),
                "notes.txt",
                p1_open_flags(8),
                p1_descriptor_flags(rights, 0),
                3,
                &payer,
            ));
            assert!(matches!(opened, Err(fs_types::ErrorCode::ReadOnly)));
            let contents = block_on(wasi_fs::read(
                &namespace,
                file.grant().expect("the owner may read the file"),
                0,
                64,
            ))
            .expect("the owner reads back");
            assert_eq!(contents.as_ref(), "日本語 한국어".as_bytes());
        }
    }

    #[test]
    fn path_open_intersects_ambient_rights_with_read_only_base() {
        let ro_base = FsDescriptor {
            path: "/".into(),
            kind: FsNodeKind::Directory,
            flags: FsDescriptorFlags::READ,
            identity: None,
            mount: None,
            open: None,
            drm: crate::vfs::DrmAttachment::NONE,
            close_watch: None,
        };
        let broad_rdonly = P1_RIGHT_FD_READ
            | P1_RIGHT_FD_READDIR
            | P1_RIGHT_FD_FILESTAT_SET_TIMES
            | P1_RIGHT_PATH_MUTATE_MASK;
        assert_eq!(
            p1_open_descriptor_flags(&ro_base, fs_types::OpenFlags::empty(), broad_rdonly, 0),
            FsDescriptorFlags::READ
        );
        assert!(
            p1_open_descriptor_flags(
                &ro_base,
                fs_types::OpenFlags::empty(),
                P1_RIGHT_FD_READ | P1_RIGHT_FD_WRITE,
                0,
            )
            .contains(FsDescriptorFlags::WRITE)
        );
        assert!(
            p1_open_descriptor_flags(&ro_base, fs_types::OpenFlags::TRUNCATE, P1_RIGHT_FD_READ, 0,)
                .contains(FsDescriptorFlags::WRITE)
        );
    }

    /// A namespace with one file, `/data`, and the time it was last
    /// modified.
    fn namespace_with_file() -> crate::Namespace<crate::test_support::UnsupportedStorage> {
        use futures_lite::future::block_on;

        let namespace = crate::Namespace::new(crate::MountTable::new(
            crate::BootFs::new(crate::EmbeddedBootFs::new(&[], &[]), crate::BOOT_DEVICE),
            1,
        ));
        let owner = FsDescriptor {
            path: "/".into(),
            kind: FsNodeKind::Directory,
            flags: FsDescriptorFlags::READ
                | FsDescriptorFlags::WRITE
                | FsDescriptorFlags::MUTATE_DIRECTORY,
            identity: None,
            mount: None,
            open: None,
            drm: crate::vfs::DrmAttachment::NONE,
            close_watch: None,
        };
        let payer = crate::StoragePayer::for_test();
        block_on(wasi_fs::open_at(
            &namespace,
            owner.grant().expect("the owner may read the directory"),
            fs_types::PathFlags::empty(),
            "data",
            fs_types::OpenFlags::CREATE,
            FsDescriptorFlags::READ,
            1,
            &payer,
        ))
        .expect("the owner creates the file");
        namespace
    }

    /// `cmd > out 2>&1`: stdout and the stderr `dup2` points at it, and a
    /// further `fd_dup` of stdout, share one open file description, so each
    /// write lands where the previous one through any of them ended and the
    /// file reads back every write in order.
    #[test]
    fn writes_through_duplicated_descriptors_share_one_offset() {
        use futures_lite::future::block_on;

        let namespace = namespace_with_file();
        let node = FsDescriptor {
            path: "/data".into(),
            kind: FsNodeKind::File,
            flags: FsDescriptorFlags::READ | FsDescriptorFlags::WRITE,
            identity: None,
            mount: None,
            open: None,
            drm: crate::vfs::DrmAttachment::NONE,
            close_watch: None,
        };
        let mut table =
            Preview1DescriptorTable::<crate::test_support::TestNetworkService>::from_entries(
                alloc::vec![
                    Some(Preview1DescriptorEntry::new(
                        Preview1Descriptor::Stdin {
                            carry: Bytes::new(),
                        },
                        false,
                    )),
                    Some(Preview1DescriptorEntry::new(
                        Preview1Descriptor::File(OpenFile::new(node.clone())),
                        false,
                    )),
                    Some(Preview1DescriptorEntry::new(
                        Preview1Descriptor::Stderr,
                        false,
                    )),
                ],
            );
        assert_eq!(table.dup2(1, 2), p1::errno::SUCCESS);
        let duplicate = table.dup(1).expect("the table has room") as i32;

        let writes: [(i32, &str); 3] = [
            (1, "標準出力 "),
            (2, "標準エラー出力 "),
            (duplicate, "표준 출력"),
        ];
        let mut guest: Vec<u8> = writes
            .iter()
            .flat_map(|(_, text)| text.as_bytes().iter().copied())
            .collect();
        let memory = Preview1AsyncMemory::new(Preview1Memory::exclusive_mut(&mut guest));
        let mut start = 0_u32;
        for (fd, text) in writes {
            let len = text.len() as u32;
            let layout = Preview1IovLayout {
                iovs: SmallVec::from_slice(&[(start, len)]),
                byte_len: len,
            };
            let Some(Preview1Descriptor::File(file)) = table.get(fd) else {
                panic!("descriptor {fd} must name the file");
            };
            let payer = crate::StoragePayer::for_test();
            let written = block_on(p1_write_open_file(
                &namespace,
                file,
                table.fdflags(fd).expect("the descriptor is open") & P1_FDFLAG_APPEND != 0,
                &memory,
                &layout,
                None,
                2,
                &payer,
            ))
            .expect("the write lands");
            assert_eq!(written, len);
            start += len;
        }

        let expected: String = writes.iter().map(|(_, text)| *text).collect();
        for (fd, _) in writes {
            let Some(Preview1Descriptor::File(file)) = table.get(fd) else {
                panic!("descriptor {fd} must name the file");
            };
            assert_eq!(block_on(p1_tell_open_file(file)), expected.len() as u64);
        }
        let contents = block_on(wasi_fs::read(
            &namespace,
            p1_grant(&node).expect("the node may be read"),
            0,
            expected.len() + 1,
        ))
        .expect("the file reads back");
        assert_eq!(contents.as_ref(), expected.as_bytes());
    }

    fn modified_nanos(
        namespace: &crate::Namespace<crate::test_support::UnsupportedStorage>,
    ) -> u64 {
        futures_lite::future::block_on(wasi_fs::stat_path(namespace, "/data", crate::Follow::No))
            .expect("the file exists")
            .modified_nanos
    }

    /// `fd_filestat_set_times` is decided by the rights the descriptor was
    /// opened with: `FD_FILESTAT_SET_TIMES` gives the file `write`, and
    /// reading alone gives it nothing to retime with.
    #[test]
    fn fd_filestat_set_times_needs_the_set_times_right() {
        use futures_lite::future::block_on;

        let namespace = namespace_with_file();
        let before = modified_nanos(&namespace);
        let file = |rights| FsDescriptor {
            flags: p1_descriptor_flags(rights, 0),
            ..match regular_file() {
                Preview1Descriptor::File(file) => file.node().clone(),
                _ => unreachable!("regular_file is a file"),
            }
        };

        let reader = file(P1_RIGHT_FD_READ);
        assert!(matches!(
            reader.grant_touch().err(),
            Some(fs_types::ErrorCode::ReadOnly)
        ));
        assert_eq!(modified_nanos(&namespace), before);

        let retimer = file(P1_RIGHT_FD_FILESTAT_SET_TIMES);
        let payer = crate::StoragePayer::for_test();
        block_on(wasi_fs::set_times(
            &namespace,
            retimer
                .grant_touch()
                .expect("FD_FILESTAT_SET_TIMES gives write"),
            None,
            Some(77),
            78,
            &payer,
        ))
        .expect("the descriptor with the right sets the times");
        assert_eq!(modified_nanos(&namespace), 77);
    }

    /// `path_filestat_set_times` is decided by the base: reading a
    /// directory gives no right to retime below it, and the right to create
    /// below it does.
    #[test]
    fn path_filestat_set_times_is_decided_by_the_base() {
        use futures_lite::future::block_on;

        let namespace = namespace_with_file();
        let before = modified_nanos(&namespace);
        let base = |rights| FsDescriptor {
            path: "/".into(),
            kind: FsNodeKind::Directory,
            flags: p1_descriptor_flags(rights, 0),
            identity: None,
            mount: None,
            open: None,
            drm: crate::vfs::DrmAttachment::NONE,
            close_watch: None,
        };

        let reader = base(P1_RIGHT_FD_READDIR);
        assert_eq!(
            p1_grant::<wasi_fs::Directory, wasi_fs::Retime>(&reader).err(),
            Some(p1::errno::ROFS)
        );
        assert_eq!(modified_nanos(&namespace), before);

        let creator = base(P1_RIGHT_PATH_CREATE_FILE);
        let payer = crate::StoragePayer::for_test();
        block_on(wasi_fs::set_times_at(
            &namespace,
            p1_grant(&creator).expect("PATH_CREATE_FILE gives mutate-directory"),
            fs_types::PathFlags::empty(),
            "data",
            None,
            Some(88),
            89,
            &payer,
        ))
        .expect("the base with the right sets the times");
        assert_eq!(modified_nanos(&namespace), 88);
    }

    fn connected_socket_entry<Net: ComponentHostNetwork>(
        service: Net,
        stream: Net::TcpStream,
    ) -> Preview1DescriptorEntry<Net> {
        Preview1DescriptorEntry::new(
            Preview1Descriptor::Socket(UnixSocket::from_tcp(UnixTcpSocket::Connected {
                family: SocketFamily::Ipv4,
                stream: OwnedTcpStream::new(crate::UnixNetwork::new(service), stream),
                peer_address: crate::NetworkIpAddress::Ipv4(crate::Ipv4Address::new([
                    127, 0, 0, 1,
                ])),
                peer_port: 80,
                options: unix_socket_options::<Net, crate::NoVsock>(),
            })),
            false,
        )
    }

    fn listening_socket_entry<Net: ComponentHostNetwork>(
        service: Net,
        listener: Net::TcpListener,
    ) -> Preview1DescriptorEntry<Net> {
        Preview1DescriptorEntry::new(
            Preview1Descriptor::Socket(UnixSocket::from_tcp(UnixTcpSocket::Listening {
                family: SocketFamily::Ipv4,
                listener: OwnedTcpListener::new(crate::UnixNetwork::new(service), listener),
                local_address: crate::unix::unspecified_address(SocketFamily::Ipv4),
                local_port: 8080,
                options: unix_socket_options::<Net, crate::NoVsock>(),
            })),
            false,
        )
    }

    /// A program that exits with a listener open retires it.
    ///
    /// Nothing on any preview1 path touched a listener before #191:
    /// `fd_close` dropped the table entry and the network service had no
    /// `tcp_listener_close` to call, so every listener a program opened
    /// stayed installed on every shard for the rest of the boot, holding
    /// the local port that `is_tcp_local_port_free` consults.
    #[test]
    fn a_preview1_listening_descriptor_retires_its_listener_when_its_table_goes_away() {
        let (service, closed) = crate::test_support::recording_listener_network_service();
        let table =
            Preview1DescriptorTable::from_entries(vec![Some(listening_socket_entry(service, 21))]);

        assert_eq!(
            closed.count(),
            0,
            "a live descriptor holds its listener open"
        );
        drop(table);
        assert_eq!(
            closed.count(),
            1,
            "the descriptor table takes its listeners with it"
        );
        assert_eq!(closed.last(), 21);
    }

    /// A listener two descriptors share is retired when the second one
    /// goes, not the first: `exec` hands the child a copy of the table,
    /// and the slab slot a retirement frees is handed to the next
    /// listen.
    #[test]
    fn a_preview1_listener_outlives_every_descriptor_but_the_last() {
        let (service, closed) = crate::test_support::recording_listener_network_service();
        let mut table =
            Preview1DescriptorTable::from_entries(vec![Some(listening_socket_entry(service, 21))]);
        let inherited = table.clone_for_exec();

        assert_eq!(table.close(0), p1::errno::SUCCESS);
        assert_eq!(
            closed.count(),
            0,
            "the inherited descriptor still holds the listener"
        );
        drop(table);
        assert_eq!(closed.count(), 0);
        drop(inherited);
        assert_eq!(
            closed.count(),
            1,
            "the last descriptor retires the listener"
        );
    }

    /// A program that exits with a socket open retires it.
    ///
    /// `fd_close` used to be the only thing that touched a preview1
    /// socket's netstack stream, and it only dropped the descriptor —
    /// so a program that exited, whether or not it had closed the fd,
    /// left the connection in its shard. In #184 eleven of them were
    /// still there, one per iteration of the workload that had opened
    /// them, each advertising a full receive window with nobody left to
    /// read it.
    #[test]
    fn a_preview1_socket_descriptor_retires_its_stream_when_its_table_goes_away() {
        let (service, closed) = crate::test_support::recording_network_service();
        let table =
            Preview1DescriptorTable::from_entries(vec![Some(connected_socket_entry(service, 11))]);

        assert_eq!(closed.count(), 0, "a live descriptor holds its stream open");
        drop(table);
        assert_eq!(
            closed.count(),
            1,
            "the descriptor table takes its sockets with it"
        );
        assert_eq!(closed.last(), 11);
    }

    /// The retirement reaches the wire: the last descriptor holding a
    /// connection puts its FIN on it.
    ///
    /// #184 gave the descriptor the duty of retiring its stream, and
    /// the tests above prove it discharges it. What retirement meant
    /// inside the stack was dropping the socket, clearing its timers
    /// and freeing its slot with nothing sent, so a program that
    /// exited with a connection open was invisible to its peer, which
    /// kept an established connection until its own timeout (#224).
    #[test]
    fn a_preview1_socket_descriptor_puts_its_fin_on_the_wire_when_its_table_goes_away() {
        use crate::network::EstablishedTcpFixture;
        use helios_netstack::TcpFlags;

        let fixture = EstablishedTcpFixture::new();
        let table = Preview1DescriptorTable::from_entries(vec![Some(connected_socket_entry(
            fixture.service(),
            fixture.stream(),
        ))]);

        assert!(
            fixture.drive().is_empty(),
            "a live descriptor owes its peer nothing"
        );

        drop(table);
        let segments = fixture.drive();
        let fin = segments
            .iter()
            .find(|segment| segment.flags.contains(TcpFlags::FIN))
            .expect("the descriptor table takes its connection down with a FIN");
        assert_eq!(
            fin.sequence,
            EstablishedTcpFixture::LOCAL_SEQUENCE.wrapping_add(1),
            "the FIN carries this side's send sequence"
        );
        assert!(
            !fin.flags.contains(TcpFlags::RST),
            "a connection with nothing unread is closed, not aborted"
        );
    }

    /// The FIN leaves on the next executor turn, not on the next
    /// protocol timer.
    ///
    /// #224 put the segment on the outbound queue and #232 kicked the
    /// packet pump from the retirement drain, but a preview1 descriptor
    /// closes its stream straight from `OwnedTcpStream::drop` and
    /// never went through that drain. Its FIN therefore sat in the
    /// queue until the pump's park expired, which on a guest with
    /// nothing else to send is `CONFIGURATION_POLL_NANOS` — a second of
    /// silence the peer spends holding an established connection
    /// (#231). This asks the park, not the wire: the previous test
    /// already proves the FIN is queued, and what was wrong was when it
    /// left.
    #[test]
    fn a_preview1_socket_descriptor_wakes_the_packet_pump_when_its_table_goes_away() {
        use crate::network::EstablishedTcpFixture;

        let fixture = EstablishedTcpFixture::new();
        let table = Preview1DescriptorTable::from_entries(vec![Some(connected_socket_entry(
            fixture.service(),
            fixture.stream(),
        ))]);

        let mut park = fixture.pump_park();
        assert!(
            !park.released(),
            "a live descriptor gives the pump nothing to publish"
        );

        drop(table);
        assert!(
            park.released(),
            "the close that queued the FIN must release the pump's park \
             rather than leave it to the next protocol timer"
        );
    }

    /// A stream two descriptors share is retired when the second one
    /// goes, not the first. `exec` hands the child a copy of the table,
    /// so closing on the first drop would take the connection out from
    /// under the process that inherited it — and the slab slot it frees
    /// is handed straight to the next connection.
    #[test]
    fn a_preview1_socket_stream_outlives_every_descriptor_but_the_last() {
        let (service, closed) = crate::test_support::recording_network_service();
        let mut table =
            Preview1DescriptorTable::from_entries(vec![Some(connected_socket_entry(service, 11))]);
        let inherited = table.clone_for_exec();

        assert_eq!(table.close(0), p1::errno::SUCCESS);
        assert_eq!(
            closed.count(),
            0,
            "the inherited descriptor still holds the stream"
        );
        drop(table);
        assert_eq!(closed.count(), 0);
        drop(inherited);
        assert_eq!(closed.count(), 1, "the last descriptor retires the stream");
    }

    fn bound_udp_socket_entry<Net: ComponentHostNetwork>(
        service: Net,
        socket: Net::UdpSocket,
    ) -> Preview1DescriptorEntry<Net> {
        Preview1DescriptorEntry::new(
            Preview1Descriptor::Socket(UnixSocket::from_udp(UnixUdpSocket::Bound {
                family: SocketFamily::Ipv4,
                socket: OwnedUdpSocket::new(crate::UnixNetwork::new(service), socket),
                local_address: crate::unix::unspecified_address(SocketFamily::Ipv4),
                local_port: 5353,
                peer: None,
                options: unix_socket_options::<Net, crate::NoVsock>(),
            })),
            false,
        )
    }

    /// A program that exits with a datagram socket open retires it.
    ///
    /// Nothing on the preview1 path touched a bound UDP socket's
    /// netstack handle: `fd_close` dropped the descriptor and left the
    /// socket installed on every shard with its `udp_slots` entry held,
    /// for the rest of the boot (#190).
    #[test]
    fn a_preview1_udp_descriptor_retires_its_socket_when_its_table_goes_away() {
        let (service, closed) = crate::test_support::recording_udp_network_service();
        let table =
            Preview1DescriptorTable::from_entries(vec![Some(bound_udp_socket_entry(service, 21))]);

        assert_eq!(closed.count(), 0, "a live descriptor holds its socket open");
        drop(table);
        assert_eq!(
            closed.count(),
            1,
            "the descriptor table takes its sockets with it"
        );
        assert_eq!(closed.last(), 21);
    }

    /// A datagram socket two descriptors share is retired when the
    /// second one goes, not the first. `exec` hands the child a copy of
    /// the table, and the slab slot a retired handle frees is handed
    /// straight to the next bind.
    #[test]
    fn a_preview1_udp_socket_outlives_every_descriptor_but_the_last() {
        let (service, closed) = crate::test_support::recording_udp_network_service();
        let mut table =
            Preview1DescriptorTable::from_entries(vec![Some(bound_udp_socket_entry(service, 21))]);
        let inherited = table.clone_for_exec();

        assert_eq!(table.close(0), p1::errno::SUCCESS);
        assert_eq!(
            closed.count(),
            0,
            "the inherited descriptor still holds the socket"
        );
        drop(table);
        assert_eq!(closed.count(), 0);
        drop(inherited);
        assert_eq!(closed.count(), 1, "the last descriptor retires the socket");
    }

    fn connected_socket() -> Preview1Descriptor<crate::test_support::TestNetworkService> {
        Preview1Descriptor::Socket(UnixSocket::from_tcp(UnixTcpSocket::Connected {
            family: SocketFamily::Ipv4,
            stream: OwnedTcpStream::new(
                crate::UnixNetwork::new(crate::test_support::test_network_service()),
                9,
            ),
            peer_address: crate::NetworkIpAddress::Ipv4(crate::Ipv4Address::new([127, 0, 0, 1])),
            peer_port: 80,
            options: unix_socket_options::<crate::test_support::TestNetworkService, crate::NoVsock>(
            ),
        }))
    }

    /// `poll_oneoff` used to emit an event for every subscription, so a guest
    /// could not tell which one fired. Only ready subscriptions are reported.
    #[test]
    fn poll_oneoff_reports_only_ready_subscriptions() {
        assert!(p1_fd_event(1, P1_EVENTTYPE_FD_READ, Ok(P1Readiness::Pending)).is_none());

        let ready = p1_fd_event(
            2,
            P1_EVENTTYPE_FD_READ,
            Ok(P1Readiness::Ready { bytes: 12 }),
        )
        .expect("a readable descriptor produces an event");
        assert_eq!(ready.userdata, 2);
        assert_eq!(ready.error, p1::errno::SUCCESS as u16);
        assert_eq!(ready.nbytes, 12);
        assert_eq!(ready.fd_flags, 0);

        let hangup = p1_fd_event(3, P1_EVENTTYPE_FD_READ, Ok(P1Readiness::Hangup))
            .expect("an ended stream is ready");
        assert_eq!(hangup.nbytes, 0);
        assert_eq!(hangup.fd_flags, P1_EVENT_FD_READWRITE_HANGUP);

        let bad = p1_fd_event(4, P1_EVENTTYPE_FD_READ, Err(p1::errno::BADF))
            .expect("a bad descriptor is reported immediately");
        assert_eq!(bad.error, p1::errno::BADF as u16);
    }

    /// A clock subscription is only ready once its deadline actually passed;
    /// until then it contributes the remaining time to the sleep budget.
    #[test]
    fn poll_oneoff_clock_is_ready_only_after_its_deadline() {
        match p1_clock_progress(1, 100, 40) {
            P1ClockProgress::Waiting(remaining) => {
                assert_eq!(remaining, Duration::from_nanos(60));
            }
            P1ClockProgress::Elapsed(_) => panic!("the deadline has not arrived yet"),
        }
        match p1_clock_progress(1, 100, 100) {
            P1ClockProgress::Elapsed(event) => {
                assert_eq!(event.event_type, P1_EVENTTYPE_CLOCK);
                assert_eq!(event.userdata, 1);
                assert_eq!(event.error, p1::errno::SUCCESS as u16);
            }
            P1ClockProgress::Waiting(_) => panic!("an arrived deadline is ready"),
        }
    }

    /// A zero timeout (deadline == now) is ready on the first pass, so
    /// `poll_oneoff` degrades to a non-blocking readiness snapshot.
    #[test]
    fn poll_oneoff_zero_timeout_never_sleeps() {
        let now = 5_000;
        // A relative timeout of zero anchors its deadline at `now`.
        assert!(matches!(
            p1_clock_progress(7, now, now),
            P1ClockProgress::Elapsed(_)
        ));
        // An absolute deadline already in the past behaves the same way.
        assert!(matches!(
            p1_clock_progress(7, now - 1, now),
            P1ClockProgress::Elapsed(_)
        ));
    }

    /// The clock and the descriptors race: a descriptor that is ready ends
    /// the wait immediately, and the clock event is not reported because its
    /// deadline never arrived.
    #[test]
    fn poll_oneoff_returns_early_when_a_descriptor_becomes_ready() {
        let subscriptions = [
            P1Subscription::Fd {
                userdata: 11,
                event_type: P1_EVENTTYPE_FD_READ,
                fd: 3,
            },
            P1Subscription::Clock {
                userdata: 12,
                monotonic: true,
                deadline_nanos: 1_000_000,
            },
        ];
        let readiness = [
            Ok(P1Readiness::Ready { bytes: 4 }),
            Ok(P1Readiness::Pending),
        ];

        let pass = p1_poll_pass(&subscriptions, &readiness, 0, 0);

        assert_eq!(pass.ready.len(), 1);
        assert_eq!(pass.ready[0].userdata, 11);
        assert_eq!(pass.ready[0].event_type, P1_EVENTTYPE_FD_READ);
        // The clock only ever bounded the sleep; it never became an event.
        assert_eq!(pass.earliest, Some(Duration::from_nanos(1_000_000)));
    }

    /// The sleep is bounded by the earliest of several clock deadlines, each
    /// judged against its own timebase.
    #[test]
    fn poll_oneoff_sleeps_until_the_earliest_deadline() {
        let clock = |userdata, monotonic, deadline_nanos| P1Subscription::Clock {
            userdata,
            monotonic,
            deadline_nanos,
        };
        let subscriptions = [
            clock(0, true, 900),
            clock(1, true, 300),
            clock(2, true, 700),
            // On the system clock this one is 150ns away, nearer than any
            // monotonic deadline above.
            clock(3, false, 5_150),
        ];
        let readiness = [Ok(P1Readiness::Pending); 4];

        let pass = p1_poll_pass(&subscriptions, &readiness, 100, 5_000);

        assert!(pass.ready.is_empty(), "no deadline has arrived");
        assert_eq!(pass.earliest, Some(Duration::from_nanos(150)));

        // Once the earliest deadline passes, it is reported and the next one
        // bounds the following sleep.
        let pass = p1_poll_pass(&subscriptions, &readiness, 100, 5_150);
        assert_eq!(pass.ready.len(), 1);
        assert_eq!(pass.ready[0].userdata, 3);
        assert_eq!(pass.earliest, Some(Duration::from_nanos(200)));
    }

    /// Regular files never block, in either direction. They used to fall
    /// through to `Ok(0)`, which `epoll` read as "not ready".
    #[test]
    fn regular_files_are_always_ready() {
        let file = regular_file();
        for event_type in [P1_EVENTTYPE_FD_READ, P1_EVENTTYPE_FD_WRITE] {
            match p1_probe_descriptor(Some(&file), event_type) {
                Ok(P1Probe::Local(readiness)) => {
                    assert!(readiness.is_ready(), "a regular file never blocks");
                    assert!(!readiness.is_hangup());
                }
                Ok(P1Probe::Network(_)) => panic!("a file is not a socket"),
                Err(errno) => panic!("probing a regular file failed with {errno}"),
            }
        }
    }

    /// A connected socket's readiness is only knowable through the network
    /// service, so the probe says so instead of silently reporting zero.
    #[test]
    fn connected_sockets_defer_to_the_network_service() {
        let socket = connected_socket();
        assert!(matches!(
            p1_probe_descriptor(Some(&socket), P1_EVENTTYPE_FD_READ),
            Ok(P1Probe::Network(helios_unix::SocketHandle::TcpStream(9)))
        ));
        assert!(matches!(
            p1_probe_descriptor(Some(&socket), P1_EVENTTYPE_FD_WRITE),
            Ok(P1Probe::Network(helios_unix::SocketHandle::TcpStream(9)))
        ));
    }

    /// Drive one call into a WASIX store's guest through its turns, the
    /// way the program driver does.
    fn drive_wasix_call(
        activity: &crate::InstanceActivity,
        signal_state: &WasixSignalState,
        call: impl core::future::Future<Output = wasmtime::Result<()>>,
    ) -> wasmtime::Result<()> {
        let turns = wasix_turns(activity, store_signals(signal_state));
        futures_lite::future::block_on(turns.drive(call))
    }

    /// The signals of a store whose process mailbox is `process`, with a
    /// thread mailbox of its own.
    fn store_signals(process: &WasixSignalState) -> WasixStoreSignals {
        WasixStoreSignals::new(WasixSignalState::new(), process.clone())
    }

    /// The turns of a WASIX store that answers to `signals`.
    fn wasix_turns(
        activity: &crate::InstanceActivity,
        signals: WasixStoreSignals,
    ) -> crate::component::GuestTurns<
        crate::test_support::ManualClockCpu,
        crate::test_support::TestRuntimeState,
        WasixStoreSignals,
    > {
        crate::component::GuestTurns::new(
            activity.turns(),
            crate::test_support::ManualClockCpu::new(),
            crate::test_support::TestRuntimeState::default(),
            signals,
        )
    }

    /// A signal raised while the guest is in its last host call ends the
    /// program with `128 + signal`, although the guest then returns from
    /// its export without meeting another interrupt check. The call meets
    /// the signal where it completes, and the signal takes precedence
    /// over the status the guest asked for, as it did when a call hook
    /// delivered it on the way back from that host call.
    #[test]
    fn a_signal_raised_in_the_last_host_call_exits_128_plus_the_signal() {
        let registry = crate::InstanceRegistry::new();
        let activity = crate::InstanceActivity::new(registry.register("signalled", 0), 0);
        let signal_state = WasixSignalState::new();
        let sender = signal_state.clone();
        // The last host call is where the program is signalled; it
        // returns without suspending, and so does the export.
        let call = core::future::poll_fn(move |_| {
            sender.raise(helios_unix::Signal::SIGTERM);
            core::task::Poll::Ready(Ok(()))
        });

        let error =
            drive_wasix_call(&activity, &signal_state, call).expect_err("the signal ends the call");
        assert_eq!(
            preview1_exit_status(&error, Some(0)),
            Some(helios_unix::ChildTermination::Signaled(
                helios_unix::SignalTermination {
                    signal: 15,
                    core_dumped: false,
                }
            ))
        );
        assert_eq!(
            signal_state.take_pending(),
            None,
            "the signal is delivered once"
        );
    }

    /// Counts the wakes a turn receives.
    #[derive(Default)]
    struct CountingWaker {
        wakes: core::sync::atomic::AtomicUsize,
    }

    impl std::task::Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.wakes.fetch_add(1, AtomicOrdering::AcqRel);
        }
    }

    /// A signal raised while the guest is suspended in a host call that
    /// never resolves wakes the turn, which ends the call with
    /// `128 + signal` instead of waiting for the host call; a
    /// condemnation raised in the same wait comes second.
    #[test]
    fn a_signal_ends_a_call_suspended_in_a_host_call_that_never_resolves() {
        let registry = crate::InstanceRegistry::new();
        let instance = registry.register("sleeping", 0);
        let activity = crate::InstanceActivity::new(instance.clone(), 0);
        let signal_state = WasixSignalState::new();
        let turns = wasix_turns(&activity, store_signals(&signal_state));
        let call = core::future::pending::<wasmtime::Result<()>>();
        let wakes = Arc::new(CountingWaker::default());
        let waker = core::task::Waker::from(wakes.clone());
        let mut cx = core::task::Context::from_waker(&waker);
        let mut driven = core::pin::pin!(turns.drive(call));

        assert!(driven.as_mut().poll(&mut cx).is_pending());
        signal_state.raise(helios_unix::Signal::SIGKILL);
        assert_eq!(
            registry.request_kill(
                instance.id(),
                crate::KillReason::Operator,
                0,
                &crate::UserResidency::default()
            ),
            crate::KillOutcome::Requested
        );
        assert!(
            wakes.wakes.load(AtomicOrdering::Acquire) >= 1,
            "the raise wakes the turn"
        );
        let core::task::Poll::Ready(Err(error)) = driven.as_mut().poll(&mut cx) else {
            panic!("the signal ends the suspended call");
        };
        assert_eq!(
            preview1_exit_status(&error, None),
            Some(helios_unix::ChildTermination::Signaled(
                helios_unix::SignalTermination {
                    signal: 9,
                    core_dumped: false,
                }
            ))
        );
        assert_eq!(signal_state.take_pending(), None, "delivered once");
    }

    /// A signal raised on one thread of a process reaches that thread's
    /// store alone: it ends the call the thread is suspended in with
    /// `128 + signal`, and a sibling store of the same process, suspended
    /// too, is neither woken nor handed the signal.
    #[test]
    fn a_thread_signal_ends_only_the_target_threads_suspended_call() {
        let registry = crate::InstanceRegistry::new();
        let instance = registry.register("threaded", 0);
        let process = WasixSignalState::new();
        let caller_thread = WasixSignalState::new();
        let target_thread = WasixSignalState::new();
        let caller_signals = WasixStoreSignals::new(caller_thread.clone(), process.clone());
        let caller_activity = crate::InstanceActivity::new(instance.clone(), 0);
        let target_activity = crate::InstanceActivity::new(instance, 0);
        let caller_turns = wasix_turns(&caller_activity, caller_signals.clone());
        let target_turns = wasix_turns(
            &target_activity,
            WasixStoreSignals::new(target_thread.clone(), process.clone()),
        );
        let caller_wakes = Arc::new(CountingWaker::default());
        let caller_waker = core::task::Waker::from(caller_wakes.clone());
        let mut caller_cx = core::task::Context::from_waker(&caller_waker);
        let target_wakes = Arc::new(CountingWaker::default());
        let target_waker = core::task::Waker::from(target_wakes.clone());
        let mut target_cx = core::task::Context::from_waker(&target_waker);
        let mut caller_call =
            core::pin::pin!(caller_turns.drive(core::future::pending::<wasmtime::Result<()>>()));
        let mut target_call =
            core::pin::pin!(target_turns.drive(core::future::pending::<wasmtime::Result<()>>()));

        assert!(caller_call.as_mut().poll(&mut caller_cx).is_pending());
        assert!(target_call.as_mut().poll(&mut target_cx).is_pending());
        target_thread.raise(helios_unix::Signal::SIGKILL);

        assert_eq!(
            caller_wakes.wakes.load(AtomicOrdering::Acquire),
            0,
            "the raise does not wake a sibling thread's turn"
        );
        assert!(
            target_wakes.wakes.load(AtomicOrdering::Acquire) >= 1,
            "the raise wakes the target thread's turn"
        );
        assert!(
            caller_call.as_mut().poll(&mut caller_cx).is_pending(),
            "the sibling's suspended call goes on"
        );
        assert!(
            caller_signals.owed_stop().is_none(),
            "the sibling is owed nothing"
        );
        let core::task::Poll::Ready(Err(error)) = target_call.as_mut().poll(&mut target_cx) else {
            panic!("the signal ends the target thread's suspended call");
        };
        assert_eq!(
            preview1_exit_status(&error, None),
            Some(helios_unix::ChildTermination::Signaled(
                helios_unix::SignalTermination {
                    signal: 9,
                    core_dumped: false,
                }
            ))
        );
        assert_eq!(target_thread.take_pending(), None, "delivered once");
        assert_eq!(
            process.take_pending(),
            None,
            "the process mailbox is untouched"
        );
    }

    /// A store owes its guest a signal raised on its own thread ahead of
    /// one raised on its process, and the process's after that. The stop
    /// says which it was: a thread-directed signal ends the thread alone,
    /// a process-directed one the whole process.
    #[test]
    fn a_store_takes_its_threads_signal_before_its_processs() {
        let process = WasixSignalState::new();
        let thread = WasixSignalState::new();
        let signals = WasixStoreSignals::new(thread.clone(), process.clone());
        process.raise(helios_unix::Signal::SIGTERM);
        thread.raise(helios_unix::Signal::SIGKILL);

        let stop = signals.owed_stop().expect("a raised thread owes a stop");
        assert_eq!(
            stop.downcast_ref::<WasixThreadSignalExit>()
                .map(|exit| exit.signal),
            Some(9)
        );
        let stop = signals.owed_stop().expect("a raised process owes a stop");
        assert_eq!(
            stop.downcast_ref::<Preview1SignalExit>()
                .map(|exit| exit.signal),
            Some(15)
        );
        assert!(signals.owed_stop().is_none());
    }

    /// A call that returns with no signal pending keeps its own result.
    #[test]
    fn a_call_with_no_signal_pending_keeps_its_result() {
        let registry = crate::InstanceRegistry::new();
        let activity = crate::InstanceActivity::new(registry.register("quiet", 0), 0);
        let signal_state = WasixSignalState::new();
        let call = core::future::ready(Ok(()));

        assert!(drive_wasix_call(&activity, &signal_state, call).is_ok());
    }

    /// A signal and a condemnation that both reach the guest in its last
    /// host call end the call with the signal, the precedence the
    /// interrupt callback gives them.
    #[test]
    fn a_signal_met_at_completion_is_delivered_ahead_of_a_kill() {
        let registry = crate::InstanceRegistry::new();
        let instance = registry.register("signalled-and-condemned", 0);
        let activity = crate::InstanceActivity::new(instance.clone(), 0);
        let signal_state = WasixSignalState::new();
        let sender = signal_state.clone();
        let call = core::future::poll_fn(move |_| {
            sender.raise(helios_unix::Signal::SIGINT);
            assert_eq!(
                registry.request_kill(
                    instance.id(),
                    crate::KillReason::Operator,
                    0,
                    &crate::UserResidency::default()
                ),
                crate::KillOutcome::Requested
            );
            core::task::Poll::Ready(Ok(()))
        });

        let error =
            drive_wasix_call(&activity, &signal_state, call).expect_err("the call is stopped");
        assert!(error.downcast_ref::<crate::InstanceKilled>().is_none());
        assert_eq!(
            preview1_exit_status(&error, None),
            Some(helios_unix::ChildTermination::Signaled(
                helios_unix::SignalTermination {
                    signal: 2,
                    core_dumped: false,
                }
            ))
        );
    }

    fn memory_of(bytes: &[u8]) -> Preview1Memory {
        Preview1Memory::from_test_slice(bytes)
    }

    /// The accessor over `bytes`, on a machine that cannot swap, so every
    /// page is present. What the accessor does once pages go missing is
    /// tested with the swap service.
    fn async_memory_of(bytes: &[u8]) -> Preview1AsyncMemory {
        Preview1AsyncMemory::new(memory_of(bytes))
    }

    /// [`async_memory_of`] for a test that reads back what a host call
    /// wrote.
    fn async_memory_over(bytes: &mut [u8]) -> Preview1AsyncMemory {
        Preview1AsyncMemory::new(Preview1Memory::exclusive_mut(bytes))
    }

    fn run<F: Future>(future: F) -> F::Output {
        futures_lite::future::block_on(future)
    }

    fn iovec_table(entries: &[(u32, u32)]) -> Vec<u8> {
        entries
            .iter()
            .flat_map(|(ptr, len)| ptr.to_le_bytes().into_iter().chain(len.to_le_bytes()))
            .collect()
    }

    /// `random_get` with a length no memory could hold is refused before
    /// anything is drawn or allocated for it, and a length that fits is
    /// filled in full through the fixed-size chunk.
    #[test]
    fn random_get_refuses_a_length_beyond_guest_memory_before_drawing() {
        let mut guest = vec![0_u8; 3 * P1_RANDOM_CHUNK_BYTES];
        let memory = Preview1Memory::exclusive_mut(&mut guest);
        let mut draws = 0;
        for (ptr, len) in [(0, u32::MAX), (16, u32::MAX), (u32::MAX, 1), (u32::MAX, 0)] {
            let status = p1_fill_random(memory, GuestAddress::wasm32(ptr), len, |_| draws += 1);
            assert_eq!(status, p1::errno::FAULT, "random_get({ptr}, {len})");
        }
        assert_eq!(draws, 0, "a refused length draws no entropy");

        let wanted = guest.len() - 5;
        let mut drawn = Vec::new();
        let status = p1_fill_random(memory, GuestAddress::wasm32(5), wanted as u32, |chunk| {
            drawn.push(chunk.len());
            chunk.fill(0xA5);
        });
        assert_eq!(status, p1::errno::SUCCESS);
        assert_eq!(
            drawn,
            [
                P1_RANDOM_CHUNK_BYTES,
                P1_RANDOM_CHUNK_BYTES,
                P1_RANDOM_CHUNK_BYTES - 5
            ],
            "each pass draws exactly the bytes it writes"
        );
        assert!(guest[..5].iter().all(|byte| *byte == 0));
        assert!(guest[5..].iter().all(|byte| *byte == 0xA5));
    }

    /// `poll_oneoff` refuses a subscription count above what the process's
    /// descriptor limit admits (`EINVAL`) before anything is collected for
    /// it, and an array that does not lie in guest memory (`EFAULT`).
    #[test]
    fn poll_oneoff_refuses_a_subscription_count_beyond_its_bounds() {
        assert_eq!(p1_subscription_limit(DescriptorLimit::DEFAULT), 2049);
        let guest = vec![0_u8; 4 * P1_SUBSCRIPTION_SIZE as usize];
        let memory = async_memory_of(&guest);
        let max = p1_subscription_limit(DescriptorLimit::new(1));
        assert_eq!(max, 3);
        for count in [u32::MAX, 4] {
            assert_eq!(
                run(p1_read_subscriptions(
                    &memory,
                    GuestAddress::wasm32(0),
                    count,
                    max,
                    0,
                    0
                ))
                .err(),
                Some(P1Stop::Errno(p1::errno::INVAL)),
                "poll_oneoff count {count} over a bound of {max}",
            );
        }
        let max = p1_subscription_limit(DescriptorLimit::new(1 << 20));
        for (ptr, count) in [(0, 5), (16, 4), (u32::MAX, 1)] {
            assert_eq!(
                run(p1_read_subscriptions(
                    &memory,
                    GuestAddress::wasm32(ptr),
                    count,
                    max,
                    0,
                    0
                ))
                .err(),
                Some(P1Stop::Errno(p1::errno::FAULT)),
                "poll_oneoff subscriptions at {ptr}, count {count}",
            );
        }
        let subscriptions = run(p1_read_subscriptions(
            &memory,
            GuestAddress::wasm32(0),
            4,
            max,
            0,
            0,
        ))
        .expect("four subscriptions fit");
        assert_eq!(subscriptions.len(), 4);
    }

    /// Vectored I/O refuses an iovec count above `IOV_MAX` (`EINVAL`) and
    /// validates the iovec array and every buffer against guest memory
    /// (`EFAULT`) before anything is gathered.
    #[test]
    fn vectored_io_refuses_iovecs_guest_memory_cannot_hold() {
        let guest = vec![0_u8; 4096];
        let memory = async_memory_of(&guest);
        let table_at = |table: &[u8]| {
            let mut guest = guest.clone();
            guest[..table.len()].copy_from_slice(table);
            guest
        };
        // More iovecs than `IOV_MAX`.
        for count in [u32::MAX, P1_IOV_MAX as u32 + 1] {
            assert_eq!(
                run(p1_read_iovs_with_byte_len(
                    &memory,
                    GuestAddress::wasm32(0),
                    count
                ))
                .err(),
                Some(P1Stop::Errno(p1::errno::INVAL))
            );
        }
        // The array does not fit.
        assert_eq!(
            run(p1_read_iovs_with_byte_len(
                &memory,
                GuestAddress::wasm32(0),
                P1_IOV_MAX as u32
            ))
            .err(),
            Some(P1Stop::Errno(p1::errno::FAULT))
        );
        // A buffer lies outside memory.
        let table = table_at(&iovec_table(&[(0, 16), (4090, u32::MAX)]));
        assert_eq!(
            run(p1_read_iovs_with_byte_len(
                &async_memory_of(&table),
                GuestAddress::wasm32(0),
                2
            ))
            .err(),
            Some(P1Stop::Errno(p1::errno::FAULT))
        );
        // Overlapping buffers may add up to more than memory holds: nothing
        // is sized by the total, so that is a valid transfer.
        let table = table_at(&iovec_table(&[(0, 4096), (0, 4096)]));
        let layout = run(p1_read_iovs_with_byte_len(
            &async_memory_of(&table),
            GuestAddress::wasm32(0),
            2,
        ))
        .expect("overlapping buffers are valid");
        assert_eq!(layout.byte_len, 8192);
        // Overlapping buffers that fit are a valid transfer.
        let table = table_at(&iovec_table(&[(64, 2048), (1024, 1024)]));
        let layout = run(p1_read_iovs_with_byte_len(
            &async_memory_of(&table),
            GuestAddress::wasm32(0),
            2,
        ))
        .expect("buffers that fit are valid");
        assert_eq!(layout.byte_len, 3072);
    }

    /// Iovecs that overlap may sum past what a 32-bit byte count holds
    /// (#806): that is refused with `EINVAL` as `readv` does, so the layout
    /// a read takes its capacity from always fits the `u32` `read_stdin`
    /// takes.
    #[test]
    fn iovecs_summing_past_u32_are_refused_not_converted() {
        let table = iovec_table(&[(0, 0x8000_0000), (0, 0x8000_0000)]);
        let memory = Preview1AsyncMemory::new(Preview1Memory {
            base: table.as_ptr() as usize,
            // Linear memory of 4 GiB: each buffer is inside it, and only
            // the iovec table, which is real, is ever read.
            len: 1 << 32,
            shared: false,
        });
        assert_eq!(
            run(p1_read_iovs_with_byte_len(
                &memory,
                GuestAddress::wasm32(0),
                2
            ))
            .err(),
            Some(P1Stop::Errno(p1::errno::INVAL))
        );
    }

    /// A gathered write copies guest memory in chunks no larger than
    /// [`GUEST_IO_CHUNK_BYTES`], in iovec order, across overlapping and empty
    /// iovecs, and hands the sink every byte once.
    #[test]
    fn gathered_writes_move_in_bounded_chunks() {
        let guest: Vec<u8> = (0..3 * GUEST_IO_CHUNK_BYTES)
            .map(|index| index as u8)
            .collect();
        let table = iovec_table(&[(0, 150_000), (7, 0), (50_000, 40_000)]);
        let table_at = guest.len() - table.len();
        let mut memory = guest.clone();
        memory[table_at..].copy_from_slice(&table);
        let memory = async_memory_of(&memory);
        let layout = run(p1_read_iovs_with_byte_len(
            &memory,
            GuestAddress::wasm32(table_at as u32),
            3,
        ))
        .expect("iovecs fit");
        let expected: Vec<u8> = guest[..150_000]
            .iter()
            .chain(&guest[50_000..90_000])
            .copied()
            .collect();
        let mut gather = Preview1Gather::new(&memory, &layout).expect("buffers fit");
        let mut stream = RecordingStream::accepting(usize::MAX);
        let sent =
            run(p1_send_gathered(&memory, &mut gather, &mut stream)).expect("every chunk is taken");
        let chunks = stream.chunks;
        assert_eq!(sent as usize, expected.len());
        assert!(chunks.len() > 1);
        assert!(
            chunks
                .iter()
                .all(|chunk| chunk.len() <= GUEST_IO_CHUNK_BYTES)
        );
        assert_eq!(chunks.concat(), expected);
    }

    /// A sink that refuses after taking some chunks leaves them written:
    /// the count of what went is the result, and a refusal before any
    /// went is the error.
    #[test]
    fn a_refusal_after_some_chunks_reports_what_went() {
        let guest = vec![1_u8; 3 * GUEST_IO_CHUNK_BYTES];
        let table = iovec_table(&[(0, (3 * GUEST_IO_CHUNK_BYTES) as u32)]);
        let mut memory = guest.clone();
        memory[..table.len()].copy_from_slice(&table);
        let memory = async_memory_of(&memory);
        let layout = run(p1_read_iovs_with_byte_len(
            &memory,
            GuestAddress::wasm32(0),
            1,
        ))
        .expect("fits");

        let mut gather = Preview1Gather::new(&memory, &layout).expect("fits");
        let sent = run(p1_send_gathered(
            &memory,
            &mut gather,
            &mut RecordingStream::accepting(1),
        ));
        assert_eq!(sent, Ok(GUEST_IO_CHUNK_BYTES as u32));

        let mut gather = Preview1Gather::new(&memory, &layout).expect("fits");
        let sent = run(p1_send_gathered(
            &memory,
            &mut gather,
            &mut RecordingStream::accepting(0),
        ));
        assert_eq!(sent, Err(P1Stop::Errno(p1::errno::AGAIN)));
    }

    /// A sink that accepts only a prefix of a chunk stops the gathered send
    /// there and reports the exact total accepted so far.
    #[test]
    fn a_partial_chunk_send_reports_exact_prefix_and_stops() {
        struct PartialStream {
            remaining_budget: usize,
            accepted: Vec<u8>,
        }
        impl Preview1ChunkedStream for PartialStream {
            async fn send(
                &mut self,
                memory: &Preview1AsyncMemory,
                gather: &mut Preview1Gather,
                len: usize,
            ) -> Result<Result<usize, i32>, GuestAccessError> {
                let mut chunk = vec![0; len];
                gather.fill(memory, &mut chunk).await?;
                if self.remaining_budget == 0 {
                    return Ok(Err(p1::errno::AGAIN));
                }
                let take = len.min(self.remaining_budget);
                self.accepted.extend_from_slice(&chunk[..take]);
                self.remaining_budget -= take;
                Ok(Ok(take))
            }
        }

        let total = 2 * GUEST_IO_CHUNK_BYTES + 123;
        let (guest, layout) = one_iovec(total);
        let memory = async_memory_of(&guest);
        let budget = GUEST_IO_CHUNK_BYTES + 4097;
        let mut gather = Preview1Gather::new(&memory, &layout).expect("fits");
        let mut stream = PartialStream {
            remaining_budget: budget,
            accepted: Vec::new(),
        };
        let sent = run(p1_send_gathered(&memory, &mut gather, &mut stream));
        assert_eq!(sent, Ok(budget as u32));
        assert_eq!(stream.accepted, guest[..budget]);
    }

    /// An empty transfer still reaches the sink once, as an empty write.
    #[test]
    fn an_empty_gathered_write_reaches_the_sink_once() {
        let guest = vec![0_u8; 64];
        let memory = async_memory_of(&guest);
        let layout = run(p1_read_iovs_with_byte_len(
            &memory,
            GuestAddress::wasm32(0),
            0,
        ))
        .expect("empty");
        let mut gather = Preview1Gather::new(&memory, &layout).expect("empty");
        let mut stream = RecordingStream::accepting(usize::MAX);
        let sent = run(p1_send_gathered(&memory, &mut gather, &mut stream));
        assert_eq!(sent, Ok(0));
        assert_eq!(stream.chunks.iter().map(Vec::len).collect::<Vec<_>>(), [0]);
    }

    /// A stream for [`p1_send_gathered`] that records every chunk it was
    /// handed.
    struct RecordingStream {
        chunks: Vec<Vec<u8>>,
        /// How many more chunks it takes before it refuses one.
        accepts: usize,
    }

    impl RecordingStream {
        fn accepting(accepts: usize) -> Self {
            Self {
                chunks: Vec::new(),
                accepts,
            }
        }
    }

    impl Preview1ChunkedStream for RecordingStream {
        async fn send(
            &mut self,
            memory: &Preview1AsyncMemory,
            gather: &mut Preview1Gather,
            len: usize,
        ) -> Result<Result<usize, i32>, GuestAccessError> {
            let mut chunk = vec![0; len];
            gather.fill(memory, &mut chunk).await?;
            self.chunks.push(chunk);
            if self.accepts == 0 {
                return Ok(Err(p1::errno::AGAIN));
            }
            self.accepts -= 1;
            Ok(Ok(len))
        }
    }

    /// Guest memory of `len` payload bytes followed by one iovec naming
    /// them, and the layout that iovec decodes to.
    fn one_iovec(len: usize) -> (Vec<u8>, Preview1IovLayout) {
        let mut guest: Vec<u8> = (0..len).map(|index| index as u8).collect();
        guest.extend(iovec_table(&[(0, len as u32)]));
        let layout = run(p1_read_iovs_with_byte_len(
            &async_memory_of(&guest),
            GuestAddress::wasm32(len as u32),
            1,
        ))
        .expect("the iovec fits");
        (guest, layout)
    }

    /// A receive reaches the guest scattered over its buffers in Chinese,
    /// Japanese and Korean alike, with the byte count and the cleared
    /// message flags after it; a buffer outside memory is `EFAULT`.
    #[test]
    fn a_receive_is_scattered_over_the_guest_buffers() {
        for text in ["你好，世界", "こんにちは世界", "안녕하세요 세계"] {
            let mut guest = vec![0xee_u8; 256];
            let memory = async_memory_over(&mut guest);
            let bytes = text.as_bytes();
            let (head, tail) = bytes.split_at(5);
            let status = run(p1_write_received(
                &memory,
                &[(0, 5), (100, tail.len() as u32 + 10)],
                bytes,
                GuestAddress::wasm32(200),
                GuestAddress::wasm32(204),
            ));
            assert_eq!(status, Ok(p1::errno::SUCCESS));
            assert_eq!(guest[..5], *head);
            assert_eq!(guest[100..100 + tail.len()], *tail);
            assert_eq!(guest[200..204], (bytes.len() as u32).to_le_bytes());
            assert_eq!(guest[204..206], [0, 0], "no message flags");
        }
        let mut guest = vec![0_u8; 16];
        let memory = async_memory_over(&mut guest);
        assert_eq!(
            run(p1_write_received(
                &memory,
                &[(12, 8)],
                b"datagram",
                GuestAddress::wasm32(0),
                GuestAddress::wasm32(4),
            )),
            Err(P1Stop::Errno(p1::errno::FAULT))
        );
    }

    /// A datagram's payload is gathered whole, across its buffers and past
    /// the size of a stream chunk, and one byte more than the protocol
    /// carries is `EMSGSIZE` with nothing taken.
    #[test]
    fn a_datagram_is_gathered_whole_or_refused() {
        let max = GUEST_IO_CHUNK_BYTES + 7;
        let mut guest: Vec<u8> = (0..max + 1).map(|index| index as u8).collect();
        let table = guest.len() as u32;
        guest.extend(iovec_table(&[(0, 9), (9, max as u32 - 9), (max as u32, 1)]));
        let memory = async_memory_of(&guest);

        let whole = run(p1_read_iovs_with_byte_len(
            &memory,
            GuestAddress::wasm32(table),
            2,
        ))
        .expect("the iovecs fit");
        let mut gather = Preview1Gather::new(&memory, &whole).expect("buffers fit");
        assert_eq!(
            run(gather.datagram(&memory, max)),
            Ok(guest[..max].to_vec())
        );
        assert_eq!(gather.remaining(), 0);

        let over = run(p1_read_iovs_with_byte_len(
            &memory,
            GuestAddress::wasm32(table),
            3,
        ))
        .expect("the iovecs fit");
        let mut gather = Preview1Gather::new(&memory, &over).expect("buffers fit");
        assert_eq!(
            run(gather.datagram(&memory, max)),
            Err(P1Stop::Errno(p1::errno::MSGSIZE))
        );
        assert_eq!(gather.remaining(), max + 1);
    }

    /// A file for [`p1_write_gathered`] to land chunks in, which records
    /// where each was asked to go.
    struct ChunkedFile {
        bytes: Vec<u8>,
        positions: Vec<WritePosition>,
        /// How many more chunks land before the file refuses one.
        accepts: usize,
        /// What another writer appends after the first chunk landed.
        other_writer: &'static [u8],
        /// How many bytes the file can still store: a chunk past it is
        /// stored in part, as a filesystem that runs out of space does.
        room: usize,
    }

    impl ChunkedFile {
        fn new(bytes: &[u8], accepts: usize) -> Self {
            Self {
                bytes: bytes.to_vec(),
                positions: Vec::new(),
                accepts,
                other_writer: b"",
                room: usize::MAX,
            }
        }
    }

    impl Preview1ChunkedFile for ChunkedFile {
        type Refusal = i32;

        async fn land(
            &mut self,
            memory: &Preview1AsyncMemory,
            gather: &mut Preview1Gather,
            position: WritePosition,
            len: usize,
        ) -> Result<Result<ChunkLanded, i32>, GuestAccessError> {
            if self.positions.len() == 1 {
                self.bytes.extend_from_slice(self.other_writer);
            }
            self.positions.push(position);
            if self.accepts == 0 {
                return Ok(Err(p1::errno::IO));
            }
            self.accepts -= 1;
            let at = match position {
                WritePosition::End => self.bytes.len(),
                WritePosition::At(at) => at as usize,
            };
            let stored = len.min(self.room);
            self.room -= stored;
            if self.bytes.len() < at + stored {
                self.bytes.resize(at + stored, 0);
            }
            gather
                .fill(memory, &mut self.bytes[at..at + stored])
                .await?;
            Ok(Ok(ChunkLanded {
                end: (at + stored) as u64,
                len: stored,
            }))
        }
    }

    /// Every chunk of an append goes to the end the file has when the
    /// chunk arrives, so bytes another writer appended between two chunks
    /// are still there afterwards.
    #[test]
    fn a_chunked_append_never_lands_on_another_writers_bytes() {
        let len = 2 * GUEST_IO_CHUNK_BYTES + 10;
        let (guest, layout) = one_iovec(len);
        let memory = async_memory_of(&guest);
        let mut gather = Preview1Gather::new(&memory, &layout).expect("buffers fit");
        let mut file = ChunkedFile::new(b"head", usize::MAX);
        file.other_writer = b"other";
        let landed = run(p1_write_gathered(
            &memory,
            &mut gather,
            WritePosition::End,
            &mut file,
        ))
        .expect("the guest's pages are present");
        let expected: Vec<u8> = b"head"
            .iter()
            .chain(&guest[..GUEST_IO_CHUNK_BYTES])
            .chain(b"other")
            .chain(&guest[GUEST_IO_CHUNK_BYTES..len])
            .copied()
            .collect();
        assert_eq!(landed, Ok((expected.len() as u64, len as u32)));
        assert_eq!(file.positions, [WritePosition::End; 3]);
        assert!(file.bytes == expected, "the other writer's bytes survive");
    }

    /// A positioned write's chunks follow one another from the position
    /// it was given.
    #[test]
    fn a_chunked_positioned_write_continues_where_the_last_chunk_ended() {
        let len = 2 * GUEST_IO_CHUNK_BYTES + 10;
        let (guest, layout) = one_iovec(len);
        let memory = async_memory_of(&guest);
        let mut gather = Preview1Gather::new(&memory, &layout).expect("buffers fit");
        let mut file = ChunkedFile::new(&[0xEE; 16], usize::MAX);
        let landed = run(p1_write_gathered(
            &memory,
            &mut gather,
            WritePosition::At(3),
            &mut file,
        ))
        .expect("the guest's pages are present");
        assert_eq!(landed, Ok((3 + len as u64, len as u32)));
        assert_eq!(
            file.positions,
            [
                WritePosition::At(3),
                WritePosition::At(3 + GUEST_IO_CHUNK_BYTES as u64),
                WritePosition::At(3 + 2 * GUEST_IO_CHUNK_BYTES as u64),
            ]
        );
        assert_eq!(file.bytes[..3], [0xEE; 3]);
        assert!(file.bytes[3..] == guest[..len]);
    }

    /// A file that refuses a chunk after taking some leaves a short write
    /// that ends where the last landed chunk did; a refusal of the first
    /// chunk is the error, and an empty write reaches the file once.
    #[test]
    fn a_refused_file_chunk_is_a_short_write() {
        let (guest, layout) = one_iovec(3 * GUEST_IO_CHUNK_BYTES);
        let memory = async_memory_of(&guest);
        let write = |accepts: usize| {
            let mut gather = Preview1Gather::new(&memory, &layout).expect("buffers fit");
            let mut file = ChunkedFile::new(b"", accepts);
            let landed = run(p1_write_gathered(
                &memory,
                &mut gather,
                WritePosition::At(0),
                &mut file,
            ))
            .expect("the guest's pages are present");
            (landed, file.positions.len())
        };
        let two = 2 * GUEST_IO_CHUNK_BYTES;
        assert_eq!(write(2), (Ok((two as u64, two as u32)), 3));
        assert_eq!(write(0), (Err(p1::errno::IO), 1));

        let (guest, layout) = one_iovec(0);
        let memory = async_memory_of(&guest);
        let mut gather = Preview1Gather::new(&memory, &layout).expect("empty");
        let mut file = ChunkedFile::new(b"four", usize::MAX);
        let landed = run(p1_write_gathered(
            &memory,
            &mut gather,
            WritePosition::End,
            &mut file,
        ))
        .expect("the guest's pages are present");
        assert_eq!(landed, Ok((4, 0)));
        assert_eq!(file.positions, [WritePosition::End]);
    }

    /// A chunk the file stores only a prefix of ends the write there: the
    /// guest is told how many bytes landed, and no later chunk is tried.
    #[test]
    fn a_chunk_stored_in_part_ends_the_write_after_the_prefix() {
        let (guest, layout) = one_iovec(3 * GUEST_IO_CHUNK_BYTES);
        let memory = async_memory_of(&guest);
        let mut gather = Preview1Gather::new(&memory, &layout).expect("buffers fit");
        let mut file = ChunkedFile::new(b"", usize::MAX);
        let prefix = GUEST_IO_CHUNK_BYTES + 5;
        file.room = prefix;
        let landed = run(p1_write_gathered(
            &memory,
            &mut gather,
            WritePosition::At(0),
            &mut file,
        ))
        .expect("the guest's pages are present");
        assert_eq!(landed, Ok((prefix as u64, prefix as u32)));
        assert_eq!(
            file.positions.len(),
            2,
            "no chunk is tried after the short one"
        );
        assert!(file.bytes == guest[..prefix]);
    }

    /// A receive whose buffers run from a present page onto one swap has
    /// taken, over a memory with its count and flags slots on page zero.
    fn receive_over_an_evicted_page() -> (crate::memory::GuestSwap, [(u32, u32); 2], Vec<u8>) {
        let mut swap = crate::memory::GuestSwap::new(3);
        swap.evict(2);
        let iovs = [
            ((TEST_PAGE + 100) as u32, 100),
            ((2 * TEST_PAGE) as u32, 200),
        ];
        (swap, iovs, cjk_bytes(300))
    }

    /// The scatter of a receive waits for a buffer page that is out
    /// rather than writing it, asks for it, and once it is back lands
    /// every byte, the count and the flags.
    #[test]
    fn a_receive_into_an_evicted_buffer_page_lands_once_the_page_is_back() {
        let (mut swap, iovs, payload) = receive_over_an_evicted_page();
        let memory = Preview1AsyncMemory::over_swap(&swap);
        let mut write = core::pin::pin!(p1_write_received(
            &memory,
            &iovs,
            &payload,
            GuestAddress::wasm32(0),
            GuestAddress::wasm32(8),
        ));
        assert!(poll_once(write.as_mut()).is_none(), "the scatter waits");
        assert_eq!(swap.queued_faults(), 1, "the page was asked for");
        assert!(swap.is_out(2));

        swap.serve();
        assert_eq!(poll_once(write.as_mut()), Some(Ok(p1::errno::SUCCESS)));
        let bytes = swap.bytes();
        assert!(bytes[TEST_PAGE + 100..TEST_PAGE + 200] == payload[..100]);
        assert!(bytes[2 * TEST_PAGE..2 * TEST_PAGE + 200] == payload[100..]);
        assert_eq!(bytes[0..4], 300_u32.to_le_bytes());
        assert_eq!(bytes[8..10], [0, 0]);
    }

    /// A buffer page that cannot come back traps the guest instead of
    /// answering it an errno.
    #[test]
    fn a_receive_into_a_lost_buffer_page_traps_the_guest() {
        let (mut swap, iovs, payload) = receive_over_an_evicted_page();
        swap.fail_reads(1);
        let memory = Preview1AsyncMemory::over_swap(&swap);
        let mut write = core::pin::pin!(p1_write_received(
            &memory,
            &iovs,
            &payload,
            GuestAddress::wasm32(0),
            GuestAddress::wasm32(8),
        ));
        assert!(poll_once(write.as_mut()).is_none());
        swap.serve();
        let stop = poll_once(write.as_mut()).expect("the scatter ends");
        assert_eq!(
            stop,
            Err(P1Stop::Trap(crate::memory::SwapFaultError::Backend))
        );
        assert!(p1_reply(stop).is_err(), "the guest traps");
    }

    #[test]
    fn readdir_truncates_trailing_header_so_partial_buffer_never_signals_eof_early() {
        use helios_hal::fs::{DirCookie, DirEntry, NodeKind};

        let entries = [
            DirEntry {
                kind: NodeKind::File,
                name: "alpha".into(),
                inode: 41,
                next: DirCookie::new(1),
            },
            DirEntry {
                kind: NodeKind::File,
                name: "utf_8.py".into(),
                inode: 99,
                next: DirCookie::new(2),
            },
        ];
        // `"alpha"` takes 24 + 5 = 29 bytes, leaving 7 bytes (< P1_DIRENT_BYTES)
        // in a 36-byte buffer. Preview 1 `readdir` treats `bufused < buf_len` as
        // end-of-directory, so those 7 bytes must hold the prefix of the next
        // header rather than leaving `buf` short.
        let first = p1_fd_readdir_records(&entries, 36, 0).expect("first readdir pass");
        assert_eq!(first.len(), 36);
        assert_eq!(u64::from_le_bytes(first[0..8].try_into().unwrap()), 1);
        assert_eq!(u64::from_le_bytes(first[8..16].try_into().unwrap()), 41);
        assert_eq!(&first[24..29], b"alpha");
        assert_eq!(&first[29..36], &2_u64.to_le_bytes()[..7]);

        // Resuming from the last complete entry's `d_next` (1) yields the full
        // second entry and `bufused < buf_len` (32 < 36) to signal true EOF.
        let second = p1_fd_readdir_records(&entries, 36, 1).expect("second readdir pass");
        assert_eq!(second.len(), 32);
        assert_eq!(u64::from_le_bytes(second[0..8].try_into().unwrap()), 2);
        assert_eq!(u64::from_le_bytes(second[8..16].try_into().unwrap()), 99);
        assert_eq!(&second[24..32], b"utf_8.py");
    }

    #[test]
    fn readdir_reports_real_inodes_matching_stat_across_buffer_sizes_and_hard_links() {
        use alloc::collections::BTreeMap;
        use alloc::string::String;
        use futures_lite::future::block_on;
        use helios_hal::fs::FileSystemRights;

        let namespace: crate::Namespace<crate::test_support::UnsupportedStorage> =
            crate::Namespace::new(crate::MountTable::new(
                crate::BootFs::new(crate::EmbeddedBootFs::new(&[], &[]), crate::BOOT_DEVICE),
                1,
            ));
        let mounted = crate::MemoryFs::new(helios_hal::fs::DeviceId::new(0x42));
        namespace
            .table()
            .mount(
                "/mounted",
                crate::MountedFs::Memory(mounted),
                crate::MountGrant {
                    rights: FileSystemRights::READ | FileSystemRights::WRITE,
                    sharing: crate::MountSharing::Shared,
                },
            )
            .expect("mounts memory fs");

        let root = FsDescriptor {
            path: "/".into(),
            kind: FsNodeKind::Directory,
            flags: FsDescriptorFlags::READ
                | FsDescriptorFlags::WRITE
                | FsDescriptorFlags::MUTATE_DIRECTORY,
            identity: None,
            mount: None,
            open: None,
            drm: crate::vfs::DrmAttachment::NONE,
            close_watch: None,
        };
        let payer = crate::StoragePayer::for_test();
        block_on(wasi_fs::create_directory_at(
            &namespace,
            root.grant().expect("root grant"),
            "work",
            1,
            &payer,
        ))
        .expect("creates /work");

        let work = block_on(wasi_fs::open_at(
            &namespace,
            root.grant().expect("root grant"),
            fs_types::PathFlags::empty(),
            "work",
            fs_types::OpenFlags::DIRECTORY,
            FsDescriptorFlags::READ
                | FsDescriptorFlags::WRITE
                | FsDescriptorFlags::MUTATE_DIRECTORY,
            1,
            &payer,
        ))
        .expect("opens /work");

        // Allocate and unlink earlier nodes so remaining entries have inode
        // numbers well past their 1-based directory cookies.
        for scratch in ["tmp-a", "tmp-b", "tmp-c", "tmp-d"] {
            block_on(wasi_fs::open_at(
                &namespace,
                work.grant().expect("work grant"),
                fs_types::PathFlags::empty(),
                scratch,
                fs_types::OpenFlags::CREATE,
                FsDescriptorFlags::READ | FsDescriptorFlags::WRITE,
                1,
                &payer,
            ))
            .expect("creates scratch file");
            block_on(wasi_fs::unlink_file_at(
                &namespace,
                work.grant().expect("work grant"),
                scratch,
                1,
                &payer,
            ))
            .expect("unlinks scratch file");
        }

        block_on(wasi_fs::create_directory_at(
            &namespace,
            work.grant().expect("work grant"),
            "subdir",
            1,
            &payer,
        ))
        .expect("creates subdir");
        for name in ["alpha.txt", "beta-longer-name.rs", "gamma.bin", "zeta"] {
            block_on(wasi_fs::open_at(
                &namespace,
                work.grant().expect("work grant"),
                fs_types::PathFlags::empty(),
                name,
                fs_types::OpenFlags::CREATE,
                FsDescriptorFlags::READ | FsDescriptorFlags::WRITE,
                1,
                &payer,
            ))
            .expect("creates file");
        }
        let link_grant = work
            .grant()
            .expect("work grant")
            .alias_into(work.grant().expect("work grant"))
            .expect("alias grant");
        block_on(wasi_fs::link_at(
            &namespace,
            link_grant,
            "alpha.txt",
            "alpha-hardlink.txt",
            1,
            &payer,
        ))
        .expect("creates hard link");
        block_on(wasi_fs::symlink_at(
            &namespace,
            work.grant().expect("work grant"),
            "alpha.txt",
            "link-to-alpha",
            1,
            &payer,
        ))
        .expect("creates symlink");

        let entries = block_on(wasi_fs::read_directory(
            &namespace,
            work.grant().expect("work read grant"),
        ))
        .expect("reads /work");
        assert_eq!(entries.len(), 7);

        let expected_names: Vec<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
        let mut expected_inodes: BTreeMap<String, u64> = BTreeMap::new();
        for entry in &entries {
            let path_stat = block_on(wasi_fs::stat_at(
                &namespace,
                work.grant().expect("work read grant"),
                fs_types::PathFlags::empty(),
                &entry.name,
            ))
            .expect("path_filestat_get succeeds");
            let path_ino = crate::object_identity(&path_stat).local();
            assert_eq!(
                entry.inode, path_ino,
                "DirEntry::inode must match path_filestat_get for {}",
                entry.name
            );
            if entry.kind != helios_hal::fs::NodeKind::Symlink {
                let open_flags = if entry.kind == helios_hal::fs::NodeKind::Directory {
                    fs_types::OpenFlags::DIRECTORY
                } else {
                    fs_types::OpenFlags::empty()
                };
                let opened = block_on(wasi_fs::open_at(
                    &namespace,
                    work.grant().expect("work read grant"),
                    fs_types::PathFlags::empty(),
                    &entry.name,
                    open_flags,
                    FsDescriptorFlags::READ,
                    1,
                    &payer,
                ))
                .expect("opens entry");
                let fd_stat = block_on(wasi_fs::stat_descriptor(&namespace, &opened))
                    .expect("fd_filestat_get succeeds");
                assert_eq!(
                    crate::object_identity(&fd_stat).local(),
                    path_ino,
                    "fd_filestat_get must match path_filestat_get for {}",
                    entry.name
                );
            }
            expected_inodes.insert(entry.name.clone(), path_ino);
        }

        // Parse the preview1 dirent stream the same way `wasi-libc` `readdir`
        // does, across buffer sizes that land inside trailing headers, on exact
        // header boundaries, mid-name, and past the whole listing.
        for buf_len in [44_u32, 48, 55, 64, 72, 96, 128, 512] {
            let mut cookie = 0_u64;
            let mut seen: Vec<(String, u64, u64)> = Vec::new();
            let mut passes = 0_usize;
            loop {
                passes += 1;
                assert!(
                    passes <= entries.len() + 2,
                    "buf_len={buf_len} failed to make forward progress"
                );
                let records =
                    p1_fd_readdir_records(&entries, buf_len, cookie).expect("readdir succeeds");
                let mut offset = 0_usize;
                while offset + P1_DIRENT_BYTES <= records.len() {
                    let d_next =
                        u64::from_le_bytes(records[offset..offset + 8].try_into().unwrap());
                    let d_ino =
                        u64::from_le_bytes(records[offset + 8..offset + 16].try_into().unwrap());
                    let namlen =
                        u32::from_le_bytes(records[offset + 16..offset + 20].try_into().unwrap())
                            as usize;
                    let name_start = offset + P1_DIRENT_BYTES;
                    let Some(name_end) = name_start.checked_add(namlen) else {
                        break;
                    };
                    if name_end > records.len() {
                        break;
                    }
                    let name = core::str::from_utf8(&records[name_start..name_end])
                        .expect("utf-8 entry name")
                        .into();
                    seen.push((name, d_next, d_ino));
                    cookie = d_next;
                    offset = name_end;
                }
                if records.len() < buf_len as usize {
                    break;
                }
            }

            let seen_names: Vec<&str> = seen.iter().map(|(name, _, _)| name.as_str()).collect();
            assert_eq!(
                seen_names, expected_names,
                "buf_len={buf_len} must return every entry exactly once"
            );
            for (name, d_next, d_ino) in &seen {
                assert_eq!(
                    *d_ino, expected_inodes[name],
                    "buf_len={buf_len}: d_ino must match stat st_ino for {name}"
                );
                assert_ne!(
                    *d_ino, *d_next,
                    "buf_len={buf_len}: d_ino must not equal the d_next cookie for {name}"
                );
            }

            let (_, alpha_next, alpha_ino) = seen
                .iter()
                .find(|(name, _, _)| name == "alpha.txt")
                .expect("alpha.txt listed");
            let (_, link_next, link_ino) = seen
                .iter()
                .find(|(name, _, _)| name == "alpha-hardlink.txt")
                .expect("alpha-hardlink.txt listed");
            assert_eq!(
                alpha_ino, link_ino,
                "buf_len={buf_len}: hard links must share d_ino"
            );
            assert_ne!(
                alpha_next, link_next,
                "buf_len={buf_len}: hard links must keep distinct d_next cookies"
            );
        }

        // A mount point listed in `/` also carries the mounted root's inode.
        let root_entries = block_on(wasi_fs::read_directory(
            &namespace,
            root.grant().expect("root read grant"),
        ))
        .expect("reads /");
        let mounted_entry = root_entries
            .iter()
            .find(|entry| entry.name == "mounted")
            .expect("/mounted listed in /");
        let mounted_stat = block_on(wasi_fs::stat_at(
            &namespace,
            root.grant().expect("root read grant"),
            fs_types::PathFlags::empty(),
            "mounted",
        ))
        .expect("stats /mounted");
        assert_eq!(
            mounted_entry.inode,
            crate::object_identity(&mounted_stat).local()
        );
        assert_ne!(mounted_entry.inode, 0);
    }
}

#[cfg(test)]
mod open_file_offset_tests {
    use super::*;
    use core::pin::Pin;
    use futures_lite::future::{block_on, poll_once};

    fn poll<T>(future: Pin<&mut impl core::future::Future<Output = T>>) -> Option<T> {
        block_on(poll_once(future))
    }

    fn namespace_with_rw_file() -> (
        crate::Namespace<crate::test_support::UnsupportedStorage>,
        FsDescriptor,
        Preview1DescriptorTable<crate::test_support::TestNetworkService>,
    ) {
        let namespace = crate::Namespace::new(crate::MountTable::new(
            crate::BootFs::new(crate::EmbeddedBootFs::new(&[], &[]), crate::BOOT_DEVICE),
            1,
        ));
        let root = FsDescriptor {
            path: "/".into(),
            kind: FsNodeKind::Directory,
            flags: FsDescriptorFlags::READ
                | FsDescriptorFlags::WRITE
                | FsDescriptorFlags::MUTATE_DIRECTORY,
            identity: None,
            mount: None,
            open: None,
            drm: crate::vfs::DrmAttachment::NONE,
            close_watch: None,
        };
        let payer = crate::StoragePayer::for_test();
        let opened = block_on(wasi_fs::open_at(
            &namespace,
            root.grant().expect("root directory grant"),
            fs_types::PathFlags::empty(),
            "shared.txt",
            fs_types::OpenFlags::CREATE,
            FsDescriptorFlags::READ | FsDescriptorFlags::WRITE,
            1,
            &payer,
        ))
        .expect("creates shared.txt");
        let table =
            Preview1DescriptorTable::<crate::test_support::TestNetworkService>::from_entries(
                alloc::vec![
                    Some(Preview1DescriptorEntry::new(
                        Preview1Descriptor::Stdin {
                            carry: Bytes::new(),
                        },
                        false,
                    )),
                    Some(Preview1DescriptorEntry::new(
                        Preview1Descriptor::File(OpenFile::new(opened.clone())),
                        false,
                    )),
                    Some(Preview1DescriptorEntry::new(
                        Preview1Descriptor::Stderr,
                        false,
                    )),
                ],
            );
        (namespace, opened, table)
    }

    fn open_file_at(
        table: &Preview1DescriptorTable<crate::test_support::TestNetworkService>,
        fd: i32,
    ) -> &OpenFile<FsDescriptor> {
        let Some(Preview1Descriptor::File(file)) = table.get(fd) else {
            panic!("descriptor {fd} must name a file");
        };
        file
    }

    /// Two overlapping writes through duplicated descriptors (`cmd > out 2>&1`)
    /// serialise on the open file description's position lock so neither
    /// overwrites the other's bytes and every byte of both reads back in order.
    #[test]
    fn concurrent_writes_through_duplicated_descriptors_preserve_every_byte() {
        let (namespace, node, mut table) = namespace_with_rw_file();
        assert_eq!(table.dup2(1, 2), p1::errno::SUCCESS);

        let first_payload = "標準出力 日本語 ".as_bytes();
        let mut swap = crate::memory::GuestSwap::new(1);
        swap.bytes_mut()[..first_payload.len()].copy_from_slice(first_payload);
        swap.evict(0);
        let first_memory = Preview1AsyncMemory::over_swap(&swap);
        let first_layout = Preview1IovLayout {
            iovs: SmallVec::from_slice(&[(0, first_payload.len() as u32)]),
            byte_len: first_payload.len() as u32,
        };

        let second_payload = "표준 출력 한국어".as_bytes();
        let mut second_guest = second_payload.to_vec();
        let second_memory =
            Preview1AsyncMemory::new(Preview1Memory::exclusive_mut(&mut second_guest));
        let second_layout = Preview1IovLayout {
            iovs: SmallVec::from_slice(&[(0, second_payload.len() as u32)]),
            byte_len: second_payload.len() as u32,
        };

        let fd1 = open_file_at(&table, 1).clone();
        let fd2 = open_file_at(&table, 2).clone();

        let payer = crate::StoragePayer::for_test();
        let mut first_write = core::pin::pin!(p1_write_open_file(
            &namespace,
            &fd1,
            false,
            &first_memory,
            &first_layout,
            None,
            10,
            &payer,
        ));
        let mut second_write = core::pin::pin!(p1_write_open_file(
            &namespace,
            &fd2,
            false,
            &second_memory,
            &second_layout,
            None,
            11,
            &payer,
        ));

        // First write acquires the position lock and suspends bringing in its guest page.
        assert!(
            poll(first_write.as_mut()).is_none(),
            "first write suspends on evicted guest page while holding position lock"
        );
        assert_eq!(swap.queued_faults(), 1);
        // Second write on the duplicated fd must park on the position lock rather than
        // reading offset 0 and overwriting the first write.
        assert!(
            poll(second_write.as_mut()).is_none(),
            "second write must wait for the first write's position lock"
        );

        swap.serve();
        assert_eq!(
            poll(first_write.as_mut()),
            Some(Ok(first_payload.len() as u32))
        );
        assert_eq!(
            poll(second_write.as_mut()),
            Some(Ok(second_payload.len() as u32))
        );

        let expected: Vec<u8> = [first_payload, second_payload].concat();
        assert_eq!(block_on(p1_tell_open_file(&fd1)), expected.len() as u64);
        assert_eq!(block_on(p1_tell_open_file(&fd2)), expected.len() as u64);

        let contents = block_on(wasi_fs::read(
            &namespace,
            p1_grant(&node).expect("read grant"),
            0,
            expected.len() + 16,
        ))
        .expect("file reads back");
        assert_eq!(contents.as_ref(), expected.as_slice());
    }

    /// Positioned I/O (`pread` and `pwrite`) does not acquire the open file
    /// description's position lock and completes immediately even while a
    /// sequential write is in flight.
    #[test]
    fn positioned_io_does_not_block_on_held_offset_lock() {
        let (namespace, node, mut table) = namespace_with_rw_file();
        assert_eq!(table.dup2(1, 2), p1::errno::SUCCESS);

        let seq_payload = "sequential-日本語".as_bytes();
        let mut swap = crate::memory::GuestSwap::new(1);
        swap.bytes_mut()[..seq_payload.len()].copy_from_slice(seq_payload);
        swap.evict(0);
        let seq_memory = Preview1AsyncMemory::over_swap(&swap);
        let seq_layout = Preview1IovLayout {
            iovs: SmallVec::from_slice(&[(0, seq_payload.len() as u32)]),
            byte_len: seq_payload.len() as u32,
        };

        let pwrite_payload = "pwrite-한국어".as_bytes();
        let mut pwrite_guest = pwrite_payload.to_vec();
        let pwrite_memory =
            Preview1AsyncMemory::new(Preview1Memory::exclusive_mut(&mut pwrite_guest));
        let pwrite_layout = Preview1IovLayout {
            iovs: SmallVec::from_slice(&[(0, pwrite_payload.len() as u32)]),
            byte_len: pwrite_payload.len() as u32,
        };

        let fd1 = open_file_at(&table, 1).clone();
        let fd2 = open_file_at(&table, 2).clone();

        let payer = crate::StoragePayer::for_test();
        let mut seq_write = core::pin::pin!(p1_write_open_file(
            &namespace,
            &fd1,
            false,
            &seq_memory,
            &seq_layout,
            None,
            10,
            &payer,
        ));
        assert!(poll(seq_write.as_mut()).is_none());

        // Positioned write and read on the duplicated descriptor must finish immediately.
        let pwrite_at = 64_u64;
        let written = block_on(poll_once(p1_write_open_file(
            &namespace,
            &fd2,
            false,
            &pwrite_memory,
            &pwrite_layout,
            Some(pwrite_at),
            11,
            &payer,
        )))
        .expect("pwrite must not block on the offset lock")
        .expect("pwrite succeeds");
        assert_eq!(written, pwrite_payload.len() as u32);

        let pread_back = block_on(poll_once(p1_pread_open_file(
            &namespace,
            &fd2,
            pwrite_at,
            pwrite_payload.len(),
        )))
        .expect("pread must not block on the offset lock")
        .expect("pread succeeds");
        assert_eq!(pread_back.as_ref(), pwrite_payload);

        // Complete the sequential write; offset advances only by seq_payload.len().
        swap.serve();
        assert_eq!(poll(seq_write.as_mut()), Some(Ok(seq_payload.len() as u32)));
        assert_eq!(block_on(p1_tell_open_file(&fd1)), seq_payload.len() as u64);

        let head = block_on(wasi_fs::read(
            &namespace,
            p1_grant(&node).expect("read grant"),
            0,
            seq_payload.len(),
        ))
        .expect("sequential prefix reads back");
        assert_eq!(head.as_ref(), seq_payload);
    }

    /// Reads, seeks and tells through one open file description serialise
    /// against an in-flight write and observe the post-write offset.
    #[test]
    fn concurrent_read_seek_and_tell_serialise_against_in_flight_write() {
        let (namespace, _node, mut table) = namespace_with_rw_file();
        assert_eq!(table.dup2(1, 2), p1::errno::SUCCESS);

        let payload = "Cjk-日本語-한국어".as_bytes();
        let mut swap = crate::memory::GuestSwap::new(1);
        swap.bytes_mut()[..payload.len()].copy_from_slice(payload);
        swap.evict(0);
        let memory = Preview1AsyncMemory::over_swap(&swap);
        let layout = Preview1IovLayout {
            iovs: SmallVec::from_slice(&[(0, payload.len() as u32)]),
            byte_len: payload.len() as u32,
        };

        let fd1 = open_file_at(&table, 1).clone();
        let fd2 = open_file_at(&table, 2).clone();

        let payer = crate::StoragePayer::for_test();
        let mut in_flight_write = core::pin::pin!(p1_write_open_file(
            &namespace, &fd1, false, &memory, &layout, None, 10, &payer,
        ));
        assert!(poll(in_flight_write.as_mut()).is_none());

        let mut tell_fut = core::pin::pin!(p1_tell_open_file(&fd2));
        let mut seek_fut = core::pin::pin!(p1_seek_open_file(&namespace, &fd2, 0, 0));
        let mut read_fut = core::pin::pin!(p1_read_open_file(&namespace, &fd2, payload.len()));

        assert!(poll(tell_fut.as_mut()).is_none(), "tell parks on lock");
        assert!(poll(seek_fut.as_mut()).is_none(), "seek parks on lock");
        assert!(poll(read_fut.as_mut()).is_none(), "read parks on lock");

        swap.serve();
        assert_eq!(
            poll(in_flight_write.as_mut()),
            Some(Ok(payload.len() as u32))
        );
        assert_eq!(poll(tell_fut.as_mut()), Some(payload.len() as u64));
        assert_eq!(poll(seek_fut.as_mut()), Some(Ok(0)));
        assert_eq!(
            poll(read_fut.as_mut()).map(|res| res.map(|b| b.to_vec())),
            Some(Ok(payload.to_vec()))
        );
        assert_eq!(block_on(p1_tell_open_file(&fd1)), payload.len() as u64);
    }

    /// A full storage budget is `NOSPC` and a refused frame is `NOMEM`;
    /// neither falls through to the catch-all `IO`.
    #[test]
    fn storage_exhaustion_has_its_own_errnos() {
        assert_eq!(
            p1_errno_from_fs(fs_types::ErrorCode::InsufficientSpace),
            p1::errno::NOSPC
        );
        assert_eq!(
            p1_errno_from_fs(fs_types::ErrorCode::InsufficientMemory),
            p1::errno::NOMEM
        );
    }

    #[test]
    fn host_fs_linux_errnos_round_trip_through_vfs_p3_and_preview1() {
        use crate::{HostFsError, HostFsErrorKind};
        use helios_hal::fs::FsError;
        use helios_hal::io::IoError;

        let cases = [
            (
                1,
                HostFsErrorKind::NotPermitted,
                FsError::NotPermitted,
                fs_types::ErrorCode::NotPermitted,
                p1::errno::PERM,
            ),
            (
                2,
                HostFsErrorKind::NoEntry,
                FsError::NoEntry,
                fs_types::ErrorCode::NoEntry,
                p1::errno::NOENT,
            ),
            (
                4,
                HostFsErrorKind::Interrupted,
                FsError::Interrupted,
                fs_types::ErrorCode::Interrupted,
                p1::errno::INTR,
            ),
            (
                5,
                HostFsErrorKind::Io,
                FsError::Io,
                fs_types::ErrorCode::Io,
                p1::errno::IO,
            ),
            (
                6,
                HostFsErrorKind::NoSuchDevice,
                FsError::NoSuchDevice,
                fs_types::ErrorCode::NoSuchDevice,
                p1::errno::NXIO,
            ),
            (
                9,
                HostFsErrorKind::BadDescriptor,
                FsError::BadDescriptor,
                fs_types::ErrorCode::BadDescriptor,
                p1::errno::BADF,
            ),
            (
                12,
                HostFsErrorKind::OutOfMemory,
                FsError::OutOfMemory,
                fs_types::ErrorCode::InsufficientMemory,
                p1::errno::NOMEM,
            ),
            (
                13,
                HostFsErrorKind::Access,
                FsError::Access,
                fs_types::ErrorCode::Access,
                p1::errno::ACCES,
            ),
            (
                16,
                HostFsErrorKind::Busy,
                FsError::Busy,
                fs_types::ErrorCode::Busy,
                p1::errno::BUSY,
            ),
            (
                17,
                HostFsErrorKind::Exist,
                FsError::Exists,
                fs_types::ErrorCode::Exist,
                p1::errno::EXIST,
            ),
            (
                18,
                HostFsErrorKind::CrossDevice,
                FsError::CrossDevice,
                fs_types::ErrorCode::CrossDevice,
                p1::errno::XDEV,
            ),
            (
                19,
                HostFsErrorKind::NoDevice,
                FsError::NoDevice,
                fs_types::ErrorCode::NoDevice,
                p1::errno::NODEV,
            ),
            (
                20,
                HostFsErrorKind::NotDirectory,
                FsError::NotDirectory,
                fs_types::ErrorCode::NotDirectory,
                p1::errno::NOTDIR,
            ),
            (
                21,
                HostFsErrorKind::IsDirectory,
                FsError::IsDirectory,
                fs_types::ErrorCode::IsDirectory,
                p1::errno::ISDIR,
            ),
            (
                22,
                HostFsErrorKind::Invalid,
                FsError::Invalid,
                fs_types::ErrorCode::Invalid,
                p1::errno::INVAL,
            ),
            (
                25,
                HostFsErrorKind::NoTty,
                FsError::NoTty,
                fs_types::ErrorCode::NoTty,
                p1::errno::NOTTY,
            ),
            (
                26,
                HostFsErrorKind::TextFileBusy,
                FsError::TextFileBusy,
                fs_types::ErrorCode::TextFileBusy,
                p1::errno::TXTBSY,
            ),
            (
                27,
                HostFsErrorKind::FileTooLarge,
                FsError::FileTooLarge,
                fs_types::ErrorCode::FileTooLarge,
                p1::errno::FBIG,
            ),
            (
                28,
                HostFsErrorKind::NoSpace,
                FsError::NoSpace,
                fs_types::ErrorCode::InsufficientSpace,
                p1::errno::NOSPC,
            ),
            (
                29,
                HostFsErrorKind::InvalidSeek,
                FsError::InvalidSeek,
                fs_types::ErrorCode::InvalidSeek,
                p1::errno::SPIPE,
            ),
            (
                30,
                HostFsErrorKind::ReadOnly,
                FsError::ReadOnly,
                fs_types::ErrorCode::ReadOnly,
                p1::errno::ROFS,
            ),
            (
                31,
                HostFsErrorKind::TooManyLinks,
                FsError::TooManyLinks,
                fs_types::ErrorCode::TooManyLinks,
                p1::errno::MLINK,
            ),
            (
                32,
                HostFsErrorKind::Pipe,
                FsError::Pipe,
                fs_types::ErrorCode::Pipe,
                p1::errno::PIPE,
            ),
            (
                35,
                HostFsErrorKind::Deadlock,
                FsError::Deadlock,
                fs_types::ErrorCode::Deadlock,
                p1::errno::DEADLK,
            ),
            (
                36,
                HostFsErrorKind::NameTooLong,
                FsError::NameTooLong,
                fs_types::ErrorCode::NameTooLong,
                p1::errno::NAMETOOLONG,
            ),
            (
                37,
                HostFsErrorKind::NoLock,
                FsError::NoLock,
                fs_types::ErrorCode::NoLock,
                p1::errno::NOLCK,
            ),
            (
                38,
                HostFsErrorKind::Unsupported,
                FsError::Unsupported,
                fs_types::ErrorCode::Unsupported,
                p1::errno::NOTSUP,
            ),
            (
                39,
                HostFsErrorKind::NotEmpty,
                FsError::NotEmpty,
                fs_types::ErrorCode::NotEmpty,
                p1::errno::NOTEMPTY,
            ),
            (
                40,
                HostFsErrorKind::Loop,
                FsError::Loop,
                fs_types::ErrorCode::Loop,
                p1::errno::LOOP,
            ),
            (
                75,
                HostFsErrorKind::Overflow,
                FsError::Overflow,
                fs_types::ErrorCode::Overflow,
                p1::errno::OVERFLOW,
            ),
            (
                84,
                HostFsErrorKind::IllegalByteSequence,
                FsError::IllegalByteSequence,
                fs_types::ErrorCode::IllegalByteSequence,
                p1::errno::ILSEQ,
            ),
            (
                90,
                HostFsErrorKind::MessageSize,
                FsError::MessageSize,
                fs_types::ErrorCode::MessageSize,
                p1::errno::MSGSIZE,
            ),
            (
                95,
                HostFsErrorKind::Unsupported,
                FsError::Unsupported,
                fs_types::ErrorCode::Unsupported,
                p1::errno::NOTSUP,
            ),
            (
                114,
                HostFsErrorKind::Already,
                FsError::Already,
                fs_types::ErrorCode::Already,
                p1::errno::ALREADY,
            ),
            (
                115,
                HostFsErrorKind::InProgress,
                FsError::InProgress,
                fs_types::ErrorCode::InProgress,
                p1::errno::INPROGRESS,
            ),
            (
                116,
                HostFsErrorKind::Stale,
                FsError::Stale,
                fs_types::ErrorCode::NoEntry,
                p1::errno::NOENT,
            ),
            (
                122,
                HostFsErrorKind::Quota,
                FsError::Quota,
                fs_types::ErrorCode::Quota,
                p1::errno::DQUOT,
            ),
            (
                131,
                HostFsErrorKind::NotRecoverable,
                FsError::NotRecoverable,
                fs_types::ErrorCode::NotRecoverable,
                p1::errno::NOTRECOVERABLE,
            ),
            (
                999,
                HostFsErrorKind::Io,
                FsError::Io,
                fs_types::ErrorCode::Io,
                p1::errno::IO,
            ),
        ];

        for (errno, expected_kind, expected_fs, expected_p3, expected_p1) in cases {
            let host = HostFsError::Server(errno);
            assert_eq!(host.kind(), expected_kind, "linux errno {errno}");
            let vfs = crate::vfs::fs_error_from_host(host);
            assert_eq!(vfs, expected_fs, "linux errno {errno}");
            let p3 = wasi_fs::fs_error_code(vfs);
            assert_eq!(
                core::mem::discriminant(&p3),
                core::mem::discriminant(&expected_p3),
                "linux errno {errno}: got {p3:?}, expected {expected_p3:?}"
            );
            assert_eq!(p1_errno_from_fs(p3), expected_p1, "linux errno {errno}");
        }

        assert_eq!(
            HostFsError::Transport(IoError::PermissionDenied).kind(),
            HostFsErrorKind::NotPermitted
        );
        assert_eq!(
            HostFsError::Transport(IoError::ReadOnly).kind(),
            HostFsErrorKind::ReadOnly
        );
        assert_eq!(
            HostFsError::Utf8.kind(),
            HostFsErrorKind::IllegalByteSequence
        );
    }
}
