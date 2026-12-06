use helios_unix::{DescriptorSlots, FutexKey, FutexTable, GuestAddress, ProcessMemoryIdentity};
extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use bytes::Bytes;
use divan::counter::ItemsCount;
use divan::{AllocProfiler, Bencher, black_box};
use helios_hal::cpu::{Cpu, HardwarePerfCounters, Instant, ProcessorId, Timebase, TimerInterrupt};
use helios_hal::fs::FileRights;
use helios_hal::numa::{NodeId, SingleNode};
use helios_hal::resource::KernelResource;
use helios_hal::watchdog::ProgressCounter;
use helios_kernel::SocketReadiness;
use helios_kernel::{
    ComponentNetworkService, DnsError, DnsErrorKind, Executor, HttpsRecord, Ipv4Address, Ipv4Cidr,
    Ipv4Route, MacAddress, NetworkAdminBackend, NetworkBridgeRequest, NetworkControlError,
    NetworkErrorDetail, NetworkIpAddress, NetworkPortId, NodeRun, Notify, PingError, PingErrorKind,
    PingReply, RegisteredTcpReadBuffer, TcpAccepted, TcpError, TcpErrorKind, TcpListener,
    TcpReadInto, TryRead, TryWrite, UdpBinding, UdpDatagram, UdpError, UdpErrorKind,
    UserMemoryPool, byte_channel,
};
use spin::{Mutex, Once};

#[global_allocator]
static ALLOC: AllocProfiler = AllocProfiler::system();

#[derive(Clone)]
struct BenchFile;

#[derive(Clone)]
struct BenchNetworkService {
    payload: Bytes,
}

struct MutexNetworkServiceSlot {
    service: Mutex<Option<BenchNetworkService>>,
}

struct OnceNetworkServiceSlot {
    service: Once<BenchNetworkService>,
}

#[derive(Clone)]
struct BenchCpu {
    timebase: Timebase,
}

impl BenchCpu {
    fn new() -> Self {
        Self {
            timebase: Timebase::new(1_000_000),
        }
    }
}

fn main() {
    divan::main();
}

/// The executing processor, which every image supplies (see
/// `helios_hal::cpu::current_processor`). This bench models a
/// one-processor machine ([`BenchCpu::processor_count`]) and divan runs
/// it on one thread, so every code path executes on processor 0.
#[unsafe(no_mangle)]
extern "Rust" fn helios_current_processor() -> ProcessorId {
    ProcessorId::new(0)
}

/// The kernel timer masks local interrupts around its deadline record;
/// a benchmark runs as a host process, where nothing interrupts a
/// thread, so there is nothing to mask.
struct BenchInterruptMask;

impl helios_hal::critical_section::LocalInterruptMask for BenchInterruptMask {
    fn mask() -> bool {
        false
    }

    unsafe fn restore(_was_enabled: bool) {}
}

helios_hal::critical_section::set_local_interrupt_mask_impl!(BenchInterruptMask);

/// Processor 0's executor on the one-processor machine this bench
/// models, which has no NUMA description. The pool is leaked over one
/// naturally aligned host block: the kernel holds it for the machine's
/// life, and the bench process is that.
fn bench_executor() -> Executor {
    const BLOCK_BYTES: usize = 64 << 20;
    let layout =
        core::alloc::Layout::from_size_align(BLOCK_BYTES, BLOCK_BYTES).expect("bench pool layout");
    // SAFETY: a non-zero layout, leaked for the process's life.
    let start = unsafe { alloc::alloc::alloc(layout) } as usize;
    assert!(start != 0, "host allocation for the bench pool failed");
    let runs = [NodeRun {
        start,
        end: start + BLOCK_BYTES,
        node: NodeId::new(0),
    }];
    let pool = Box::leak(Box::new(UserMemoryPool::new(
        &SingleNode::new(1),
        ProcessorId::new(0),
        &runs,
    )));
    let group = helios_kernel::ExecutorGroup::new(pool);
    Executor::new(group, ProgressCounter::new(), ProcessorId::new(0))
}

#[divan::bench(args = [16usize, 64, 256])]
fn descriptor_insert_close_reuse(bencher: Bencher, count: usize) {
    descriptor_insert_close_reuse_with_table(bencher, count, DescriptorSlots::new);
}

#[divan::bench(args = [16usize, 64, 256])]
fn descriptor_insert_close_reuse_preallocated(bencher: Bencher, count: usize) {
    descriptor_insert_close_reuse_with_table(bencher, count, || {
        DescriptorSlots::with_capacity(count)
    });
}

fn descriptor_insert_close_reuse_with_table(
    bencher: Bencher,
    count: usize,
    new_table: impl Fn() -> DescriptorSlots<KernelResource<BenchFile, FileRights>>,
) {
    bencher.counter(ItemsCount::new(count)).bench_local(|| {
        let mut table = new_table();
        let mut descriptors = [0i32; 256];
        for (index, descriptor) in descriptors.iter_mut().enumerate().take(count) {
            *descriptor = table
                .insert_entry(file(index as u64))
                .expect("descriptor insert should succeed") as i32;
        }
        for descriptor in descriptors.into_iter().take(count) {
            black_box(
                table
                    .close(descriptor)
                    .expect("descriptor close should succeed"),
            );
        }
    });
}

#[divan::bench]
fn descriptor_sparse_renumber_reuse(bencher: Bencher) {
    descriptor_sparse_renumber_reuse_with_table(bencher, DescriptorSlots::new);
}

#[divan::bench]
fn descriptor_sparse_renumber_reuse_preallocated(bencher: Bencher) {
    descriptor_sparse_renumber_reuse_with_table(bencher, || DescriptorSlots::with_capacity(256));
}

#[divan::bench(args = [1usize, 64, 1024])]
fn component_fs_resolve_child_path(bencher: Bencher, count: usize) {
    // WASI filesystem operations resolve descriptor-relative paths on most
    // calls. The production resolver now writes the normalized output in one
    // pass; keep this benchmark next to the old segment-Vec shape so allocation
    // regressions are visible instead of hidden inside full FS workloads.
    bencher.counter(ItemsCount::new(count)).bench_local(|| {
        for _ in 0..count {
            black_box(
                helios_kernel::resolve_child_path(
                    "/sandbox/usr/local/share",
                    "python/./lib/site-packages/module.py",
                )
                .expect("component fs path benchmark should resolve inside the base"),
            );
        }
    });
}

#[divan::bench(args = [1usize, 64, 1024])]
fn component_fs_resolve_child_path_segment_vec_baseline(bencher: Bencher, count: usize) {
    bencher.counter(ItemsCount::new(count)).bench_local(|| {
        for _ in 0..count {
            black_box(
                resolve_child_path_segment_vec_baseline(
                    "/sandbox/usr/local/share",
                    "python/./lib/site-packages/module.py",
                )
                .expect("component fs path baseline should resolve inside the base"),
            );
        }
    });
}

fn resolve_child_path_segment_vec_baseline(base: &str, child: &str) -> Result<String, ()> {
    if child.starts_with('/') {
        return Err(());
    }

    let mut segments = split_absolute_path_segment_vec_baseline(base)?;
    for segment in child.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(());
        }
        segments.push(segment.to_string());
    }
    Ok(build_absolute_path_segment_vec_baseline(&segments))
}

fn split_absolute_path_segment_vec_baseline(path: &str) -> Result<Vec<String>, ()> {
    if !path.starts_with('/') {
        return Err(());
    }

    let mut segments = Vec::new();
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(());
        }
        segments.push(segment.to_string());
    }
    Ok(segments)
}

fn build_absolute_path_segment_vec_baseline(segments: &[String]) -> String {
    if segments.is_empty() {
        return String::from("/");
    }

    let mut path = String::new();
    for segment in segments {
        path.push('/');
        path.push_str(segment);
    }
    path
}

#[divan::bench(args = [1usize, 64, 1024])]
fn component_fs_directory_membership(bencher: Bencher, count: usize) {
    bencher.counter(ItemsCount::new(count)).bench_local(|| {
        for _ in 0..count {
            black_box(helios_kernel::path_is_within_directory(
                "/sandbox/usr/local/share/python/lib.py",
                "/sandbox/usr/local/share",
            ));
        }
    });
}

#[divan::bench(args = [1usize, 64, 1024])]
fn component_fs_directory_prefix_string_baseline(bencher: Bencher, count: usize) {
    bencher.counter(ItemsCount::new(count)).bench_local(|| {
        for _ in 0..count {
            let prefix = helios_kernel::directory_prefix("/sandbox/usr/local/share");
            black_box(
                "/sandbox/usr/local/share/python/lib.py".starts_with(&prefix)
                    && "/sandbox/usr/local/share/python/lib.py" != "/sandbox/usr/local/share",
            );
        }
    });
}

fn descriptor_sparse_renumber_reuse_with_table(
    bencher: Bencher,
    new_table: impl Fn() -> DescriptorSlots<KernelResource<BenchFile, FileRights>>,
) {
    bencher.bench_local(|| {
        let mut table = new_table();
        let descriptor = table
            .insert_entry(file(0))
            .expect("descriptor insert should succeed") as i32;
        table
            .renumber(descriptor, 255)
            .expect("sparse descriptor renumber should succeed");
        black_box(
            table
                .insert_entry(file(1))
                .expect("descriptor insert should reuse sparse free slot"),
        );
    });
}

#[divan::bench(args = [16usize, 64, 256])]
fn byte_channel_write_try_read(bencher: Bencher, count: usize) {
    bencher.counter(ItemsCount::new(count)).bench_local(|| {
        let (writer, reader) = byte_channel();
        let payload = Bytes::from_static(b"helios-byte-channel");
        for _ in 0..count {
            assert_eq!(
                writer.try_write(payload.clone()),
                TryWrite::Written,
                "reader is alive and the channel has room during the benchmark"
            );
        }
        for _ in 0..count {
            match reader.try_read() {
                TryRead::Ready(bytes) => {
                    black_box(bytes);
                }
                TryRead::Pending => panic!("byte channel benchmark lost queued bytes"),
                TryRead::Eof => panic!("byte channel benchmark reached EOF before draining bytes"),
            }
        }
    });
}

#[divan::bench]
fn byte_channel_create_drop(bencher: Bencher) {
    bencher.bench_local(|| {
        black_box(byte_channel());
    });
}

#[divan::bench(args = [1usize, 64, 256])]
fn byte_channel_write_owned_vec_chunk(bencher: Bencher, count: usize) {
    // Models WASI stdout/stderr after the stream consumer has already filled a
    // Vec from guest memory. Passing ownership to `Bytes` avoids the old second
    // channel copy: 256 x 4 KiB chunks measured 258 allocs / 1.057 MB instead
    // of the copied path's 514 allocs / 2.105 MB on this host.
    bencher.counter(ItemsCount::new(count)).bench_local(|| {
        let (writer, reader) = byte_channel();
        for _ in 0..count {
            let bytes = alloc::vec![7; 4096];
            assert_eq!(
                writer.try_write(Bytes::from(bytes)),
                TryWrite::Written,
                "reader is alive and the channel has room during the benchmark"
            );
        }
        drain_byte_channel(reader, count);
    });
}

#[divan::bench(args = [1usize, 64, 256])]
fn byte_channel_write_copied_vec_chunk(bencher: Bencher, count: usize) {
    // Retained as the regression baseline for
    // `ComponentStoreData::poll_write_output_bytes` callers that only have a
    // borrowed slice and must create owned pipe data.
    bencher.counter(ItemsCount::new(count)).bench_local(|| {
        let (writer, reader) = byte_channel();
        for _ in 0..count {
            let bytes = alloc::vec![7; 4096];
            assert_eq!(
                writer.try_write(Bytes::copy_from_slice(&bytes)),
                TryWrite::Written,
                "reader is alive and the channel has room during the benchmark"
            );
        }
        drain_byte_channel(reader, count);
    });
}

fn drain_byte_channel(reader: helios_kernel::ByteReader, count: usize) {
    for _ in 0..count {
        match reader.try_read() {
            TryRead::Ready(bytes) => {
                black_box(bytes);
            }
            TryRead::Pending => panic!("byte channel benchmark lost queued bytes"),
            TryRead::Eof => panic!("byte channel benchmark reached EOF before draining bytes"),
        }
    }
}

#[divan::bench(args = [1usize, 16, 64])]
fn futex_prepare_complete_distinct_keys(bencher: Bencher, count: usize) {
    let memory = ProcessMemoryIdentity::new(1);
    bencher.counter(ItemsCount::new(count)).bench_local(|| {
        let table = FutexTable::new();
        let mut registrations = [const { None }; 64];
        for (index, registration) in registrations.iter_mut().take(count).enumerate() {
            *registration = Some(table.prepare_wait(FutexKey::new(
                memory,
                GuestAddress::new(u64::try_from(index + 1).expect("futex bench address fits")),
            )));
            black_box(
                registration
                    .as_ref()
                    .expect("futex bench registration should be present")
                    .is_released(),
            );
        }
        // Dropping a registration completes it.
        drop(registrations);
    });
}

#[divan::bench(args = [1usize, 64, 1024])]
fn timer_sleep_future_create_drop(bencher: Bencher, count: usize) {
    let timer = bench_executor().timer(BenchCpu::new());
    // Created-but-never-polled sleeps model timeout candidates that lose a
    // select/race before the executor parks the task. They must not allocate,
    // and neither does a pending sleep: it links the wheel node it carries.
    bencher.counter(ItemsCount::new(count)).bench_local(|| {
        for _ in 0..count {
            black_box(timer.sleep_for(core::time::Duration::from_micros(500)));
        }
    });
}

#[divan::bench(args = [1usize, 64, 1024])]
fn notify_presignaled_future_wait(bencher: Bencher, count: usize) {
    let notify = Notify::new();
    // A pre-signaled wait models the executor fast path after a producer has
    // already made progress. This measured about 20 ns/op on this host with a
    // zero-allocation median, so current TCP throughput work should not chase
    // Notify before larger boxed-future and device-path costs are removed.
    bencher.counter(ItemsCount::new(count)).bench_local(|| {
        for _ in 0..count {
            notify.notify_one();
            futures_lite::future::block_on(notify.notified());
        }
    });
}

#[divan::bench(args = [1usize, 64, 1024])]
fn notify_coalesced_presignaled_future_wait(bencher: Bencher, count: usize) {
    let notify = Notify::new();
    // Coalesced notification is the common progress-signal shape for packet
    // pumps and executor wakeups. Keeping this allocation-free is the guardrail;
    // the measured cost is small compared with TCP bridge/backend work.
    bencher.counter(ItemsCount::new(count)).bench_local(|| {
        for _ in 0..count {
            notify.notify_one_coalesced();
            futures_lite::future::block_on(notify.notified());
        }
    });
}

#[divan::bench(args = [1usize, 64, 1024])]
fn executor_spawn_detached_run_global(bencher: Bencher, count: usize) {
    let executor = bench_executor();
    let spawner = executor.spawner(BenchCpu::new());
    let timer = executor.timer(BenchCpu::new());
    // Task allocation includes the scheduler capture stored by async-task. This
    // benchmark keeps the per-task byte count visible while we move toward a
    // pooled task/waker design; removing the runtime progress-mode field moved
    // global no-op tasks from 73 B to 65 B on this host.
    bencher.counter(ItemsCount::new(count)).bench_local(|| {
        for _ in 0..count {
            spawner.spawn_detached(async {});
        }
        let stats = executor.run_until_stalled_with_stats(&timer);
        assert_eq!(stats.global_runnable_count(), count);
        assert_eq!(stats.local_runnable_count(), 0);
    });
}

#[divan::bench(args = [1usize, 64, 1024])]
fn executor_spawn_detached_run_local(bencher: Bencher, count: usize) {
    let executor = bench_executor();
    let spawner = executor.spawner(BenchCpu::new());
    let timer = executor.timer(BenchCpu::new());
    // Local tasks still carry owner-processor routing state, so the scheduler
    // capture is slightly larger than the global path: 73 B per no-op task on
    // this host after removing the runtime progress-mode field.
    bencher.counter(ItemsCount::new(count)).bench_local(|| {
        for _ in 0..count {
            spawner.spawn_local_detached(async {});
        }
        let stats = executor.run_until_stalled_with_stats(&timer);
        assert_eq!(stats.local_runnable_count(), count);
        assert_eq!(stats.global_runnable_count(), 0);
    });
}

#[divan::bench(args = [1usize, 64, 1024])]
fn component_network_direct_tcp_read(bencher: Bencher, count: usize) {
    let service = BenchNetworkService {
        payload: Bytes::copy_from_slice(&[7; 4096]),
    };
    bencher.counter(ItemsCount::new(count)).bench_local(|| {
        for _ in 0..count {
            let bytes = futures_lite::future::block_on(service.tcp_read(1, 4096, 0))
                .expect("direct benchmark TCP read should succeed")
                .expect("direct benchmark TCP read should return data");
            black_box(bytes);
        }
    });
}

// The component host's read path, as a component reaches it. It used to
// run through an erased adapter that boxed one future per call — 1024
// reads measured about 16.9 us against 7.5 us direct, and allocated
// 1024 x 32 B — and this benchmark measured that tax. The host is
// generic over the machine's network service now (#219), so the same
// call is the direct one and the benchmark holds the floor it used to
// name.
#[divan::bench(args = [1usize, 64, 1024])]
fn component_network_tcp_read(bencher: Bencher, count: usize) {
    let service = BenchNetworkService {
        payload: Bytes::copy_from_slice(&[7; 4096]),
    };
    bencher.counter(ItemsCount::new(count)).bench_local(|| {
        for _ in 0..count {
            let bytes = futures_lite::future::block_on(service.tcp_read(1, 4096, 0))
                .expect("benchmark TCP read should succeed")
                .expect("benchmark TCP read should return data");
            black_box(bytes);
        }
    });
}

#[divan::bench(args = [1usize, 64, 1024])]
fn runtime_network_service_mutex_lookup(bencher: Bencher, count: usize) {
    let slot = MutexNetworkServiceSlot::new(component_network_service());
    bencher.counter(ItemsCount::new(count)).bench_local(|| {
        for _ in 0..count {
            black_box(slot.get());
        }
    });
}

// This models `RuntimeState::network_service()` after the service has been
// installed. The syscall hot path only needs an immutable service handle, so a
// Once read avoids the old uncontended spin mutex around every network call.
#[divan::bench(args = [1usize, 64, 1024])]
fn runtime_network_service_once_lookup(bencher: Bencher, count: usize) {
    let slot = OnceNetworkServiceSlot::new(component_network_service());
    bencher.counter(ItemsCount::new(count)).bench_local(|| {
        for _ in 0..count {
            black_box(slot.get());
        }
    });
}

fn file(id: u64) -> KernelResource<BenchFile, FileRights> {
    black_box(id);
    let resource = KernelResource::new(BenchFile, FileRights::READ | FileRights::WRITE);
    black_box(resource)
}

fn component_network_service() -> BenchNetworkService {
    BenchNetworkService {
        payload: Bytes::copy_from_slice(&[7; 4096]),
    }
}

impl MutexNetworkServiceSlot {
    fn new(service: BenchNetworkService) -> Self {
        Self {
            service: Mutex::new(Some(service)),
        }
    }

    fn get(&self) -> Option<BenchNetworkService> {
        self.service.lock().clone()
    }
}

impl OnceNetworkServiceSlot {
    fn new(service: BenchNetworkService) -> Self {
        let slot = Self {
            service: Once::new(),
        };
        slot.service.call_once(|| service);
        slot
    }

    fn get(&self) -> Option<BenchNetworkService> {
        self.service.get().cloned()
    }
}

impl ComponentNetworkService for BenchNetworkService {
    type TcpStream = u64;
    type TcpListener = u64;
    type UdpSocket = u64;
    type TxPayload = Vec<u8>;

    // The in-memory doubles model an always-ready loopback peer.
    fn tcp_readiness(
        &self,
        _: Self::TcpStream,
    ) -> impl Future<Output = Result<SocketReadiness, TcpError>> + Send + '_ {
        core::future::ready(Ok(SocketReadiness {
            readable: true,
            writable: true,
            hangup: false,
        }))
    }

    fn tcp_listener_readiness(
        &self,
        _: Self::TcpListener,
    ) -> impl Future<Output = Result<SocketReadiness, TcpError>> + Send + '_ {
        core::future::ready(Ok(SocketReadiness {
            readable: true,
            writable: false,
            hangup: false,
        }))
    }

    fn udp_readiness(
        &self,
        _: Self::UdpSocket,
    ) -> impl Future<Output = Result<SocketReadiness, UdpError>> + Send + '_ {
        core::future::ready(Ok(SocketReadiness {
            readable: true,
            writable: true,
            hangup: false,
        }))
    }

    fn hardware_address(&self) -> [u8; 6] {
        [2, 0, 0, 0, 0, 1]
    }

    fn owns_ip_address(&self, _address: NetworkIpAddress) -> bool {
        false
    }

    fn revalidate_lease(&self) -> impl Future<Output = ()> + Send + '_ {
        core::future::ready(())
    }

    async fn ipv4_cidr(&self) -> Option<Ipv4Cidr> {
        None
    }

    async fn ping(&self, _host: &str, _timeout_nanos: u64) -> Result<PingReply, PingError> {
        Err(bench_ping_error())
    }

    async fn dns_resolve(
        &self,
        _host: &str,
        _timeout_nanos: u64,
    ) -> Result<alloc::vec::Vec<NetworkIpAddress>, DnsError> {
        Err(bench_dns_error())
    }

    async fn dns_resolve_https(
        &self,
        _host: &str,
        _port: u16,
        _timeout_nanos: u64,
    ) -> Result<Option<HttpsRecord>, DnsError> {
        Err(bench_dns_error())
    }

    fn dns_servers(&self) -> alloc::vec::Vec<NetworkIpAddress> {
        alloc::vec::Vec::new()
    }

    async fn tcp_connect_start(
        &self,
        _remote_address: NetworkIpAddress,
        _port: u16,
        _local_port: u16,
        _hop_limit: u8,
    ) -> Result<(Self::TcpStream, helios_kernel::TcpConnectPoll), TcpError> {
        Err(bench_tcp_error())
    }

    async fn tcp_connect_poll(
        &self,
        _stream: Self::TcpStream,
    ) -> Result<helios_kernel::TcpConnectPoll, TcpError> {
        Err(bench_tcp_error())
    }

    fn tcp_local_endpoint(
        &self,
        _stream: Self::TcpStream,
    ) -> Result<Option<(NetworkIpAddress, u16)>, TcpError> {
        Err(bench_tcp_error())
    }

    async fn tcp_connect(
        &self,
        _host: &str,
        _port: u16,
        _timeout_nanos: u64,
    ) -> Result<Self::TcpStream, TcpError> {
        Ok(1)
    }

    async fn tcp_connect_from(
        &self,
        _host: &str,
        _port: u16,
        _local_port: u16,
        _hop_limit: u8,
        _timeout_nanos: u64,
    ) -> Result<Self::TcpStream, TcpError> {
        Ok(1)
    }

    async fn tcp_connect_address(
        &self,
        _remote_address: NetworkIpAddress,
        _port: u16,
        _local_port: u16,
        _hop_limit: u8,
        _processor: ProcessorId,
        _timeout_nanos: u64,
    ) -> Result<Self::TcpStream, TcpError> {
        Ok(1)
    }

    async fn tcp_listen(
        &self,
        _local_address: NetworkIpAddress,
        local_port: u16,
        _backlog: u16,
        _hop_limit: u8,
    ) -> Result<TcpListener<Self::TcpListener>, TcpError> {
        Ok(TcpListener {
            listener: 1,
            local_port,
        })
    }

    fn tcp_set_hop_limit(&self, _stream: Self::TcpStream, _hop_limit: u8) -> Result<(), TcpError> {
        Ok(())
    }

    fn tcp_listener_set_hop_limit(
        &self,
        _listener: Self::TcpListener,
        _hop_limit: u8,
    ) -> Result<(), TcpError> {
        Ok(())
    }

    fn udp_connect(
        &self,
        _socket: Self::UdpSocket,
        _remote_address: NetworkIpAddress,
        _port: u16,
    ) -> Result<(), UdpError> {
        Ok(())
    }

    fn udp_disconnect(&self, _socket: Self::UdpSocket) -> Result<(), UdpError> {
        Ok(())
    }

    fn udp_set_hop_limit(&self, _socket: Self::UdpSocket, _hop_limit: u8) -> Result<(), UdpError> {
        Ok(())
    }

    async fn tcp_accept(
        &self,
        _listener: Self::TcpListener,
        _timeout_nanos: u64,
    ) -> Result<TcpAccepted<Self::TcpStream>, TcpError> {
        Err(bench_tcp_error())
    }

    fn tcp_transmit_payload(&self, bytes: usize) -> Result<Self::TxPayload, TcpError> {
        Ok(alloc::vec![0; bytes])
    }

    async fn tcp_write_all<'a, Pieces>(
        &'a self,
        _stream: Self::TcpStream,
        _pieces: Pieces,
        _timeout_nanos: u64,
    ) -> Result<(), TcpError>
    where
        Pieces: Iterator<Item = Result<Bytes, TcpError>> + Send + 'a,
    {
        Ok(())
    }

    async fn tcp_write_all_bytes(
        &self,
        _stream: Self::TcpStream,
        _bytes: Bytes,
        _timeout_nanos: u64,
    ) -> Result<(), TcpError> {
        Ok(())
    }

    async fn tcp_read(
        &self,
        _stream: Self::TcpStream,
        _max_bytes: u32,
        _timeout_nanos: u64,
    ) -> Result<Option<Bytes>, TcpError> {
        Ok(Some(self.payload.clone()))
    }

    async fn tcp_read_into<'a>(
        &'a self,
        _stream: Self::TcpStream,
        buffer: &'a mut RegisteredTcpReadBuffer<'_>,
        _timeout_nanos: u64,
    ) -> Result<TcpReadInto, TcpError> {
        Ok(TcpReadInto::Data(
            helios_netstack::TcpReceiveBuffer::write_from(buffer, &self.payload),
        ))
    }

    async fn tcp_peek_into<'a>(
        &'a self,
        stream: Self::TcpStream,
        buffer: &'a mut RegisteredTcpReadBuffer<'_>,
        timeout_nanos: u64,
    ) -> Result<TcpReadInto, TcpError> {
        self.tcp_read_into(stream, buffer, timeout_nanos).await
    }

    async fn tcp_shutdown_send(&self, _stream: Self::TcpStream) -> Result<(), TcpError> {
        Ok(())
    }

    fn tcp_close(&self, _stream: Self::TcpStream) {}

    fn tcp_listener_close(&self, _listener: Self::TcpListener) {}

    async fn udp_bind(
        &self,
        _local_address: NetworkIpAddress,
        local_port: u16,
    ) -> Result<UdpBinding<Self::UdpSocket>, UdpError> {
        Ok(UdpBinding {
            socket: 1,
            local_port,
        })
    }

    async fn udp_send(
        &self,
        _socket: Self::UdpSocket,
        _host: &str,
        _port: u16,
        bytes: &[u8],
        _timeout_nanos: u64,
    ) -> Result<u64, UdpError> {
        Ok(bytes.len() as u64)
    }

    async fn udp_send_address(
        &self,
        _socket: Self::UdpSocket,
        _remote_address: NetworkIpAddress,
        _port: u16,
        bytes: &[u8],
        _timeout_nanos: u64,
    ) -> Result<u64, UdpError> {
        Ok(bytes.len() as u64)
    }

    async fn udp_receive(
        &self,
        _socket: Self::UdpSocket,
        _max_bytes: u32,
        _timeout_nanos: u64,
    ) -> Result<Option<UdpDatagram>, UdpError> {
        Err(bench_udp_error())
    }

    async fn udp_peek(
        &self,
        socket: Self::UdpSocket,
        max_bytes: u32,
        timeout_nanos: u64,
    ) -> Result<Option<UdpDatagram>, UdpError> {
        self.udp_receive(socket, max_bytes, timeout_nanos).await
    }

    async fn udp_join_multicast_v4(
        &self,
        _socket: Self::UdpSocket,
        _group: Ipv4Address,
        _interface: Ipv4Address,
    ) -> Result<(), UdpError> {
        Ok(())
    }

    async fn udp_leave_multicast_v4(
        &self,
        _socket: Self::UdpSocket,
        _group: Ipv4Address,
        _interface: Ipv4Address,
    ) -> Result<(), UdpError> {
        Ok(())
    }

    fn udp_close(&self, _socket: Self::UdpSocket) {}
}

impl Cpu for BenchCpu {
    type Hypervisor = core::convert::Infallible;
    type Native = core::convert::Infallible;
    const TIMER_INTERRUPT: TimerInterrupt = TimerInterrupt::Deadline;

    fn processor_count(&self) -> usize {
        1
    }

    fn bootstrap_processor(&self) -> ProcessorId {
        ProcessorId::new(0)
    }

    fn park_current(&self, _masked: helios_hal::critical_section::LocalInterruptsMasked) {}

    type WakeOnlyMask = ();

    fn mask_to_wake_only(&self) {
        panic!("this bench platform never freezes")
    }

    fn park_wake_only(&self, _word: &core::sync::atomic::AtomicU8, _held: u8) {
        panic!("this bench platform never freezes")
    }

    fn start_processor(&self, _processor: ProcessorId) {}

    fn wake_processor(&self, _processor: ProcessorId) {}

    fn stop_current(&self) {
        panic!("bench CPU never stops a processor")
    }

    fn restart_processor(&self, _processor: ProcessorId) {
        panic!("bench CPU never restarts a processor")
    }

    fn now(&self) -> Instant {
        Instant::new(0)
    }

    fn timebase(&self) -> Timebase {
        self.timebase
    }

    fn hardware_perf_counters(&self) -> HardwarePerfCounters {
        HardwarePerfCounters::default()
    }

    fn set_deadline(&self, _deadline: Instant) {}

    fn publish_executable(&self, _ptr: *const u8, _len: usize) {}

    fn unpublish_executable(&self, _ptr: *const u8, _len: usize) {}

    fn native_feature_probe(&self) -> Option<fn(&str) -> Option<bool>> {
        None
    }

    fn shutdown(&self) -> ! {
        panic!("benchmark CPU cannot shut down")
    }

    fn reboot(&self) -> ! {
        panic!("benchmark CPU cannot reboot")
    }
}

impl NetworkAdminBackend for BenchNetworkService {
    fn network_stats(&self) -> helios_kernel::NetworkStats {
        helios_kernel::NetworkStats::default()
    }

    async fn bridge_port(
        &self,
        _port: NetworkPortId,
        _bridge: NetworkBridgeRequest,
    ) -> Result<(), NetworkControlError> {
        Err(NetworkControlError::BackendFault)
    }

    async fn unbridge_port(&self, _port: NetworkPortId) -> Result<(), NetworkControlError> {
        Err(NetworkControlError::BackendFault)
    }

    async fn acquire_dhcp(&self, _port: NetworkPortId) -> Result<Ipv4Cidr, NetworkControlError> {
        Err(NetworkControlError::BackendFault)
    }

    async fn add_address(
        &self,
        _port: NetworkPortId,
        _address: Ipv4Cidr,
    ) -> Result<(), NetworkControlError> {
        Err(NetworkControlError::BackendFault)
    }

    async fn remove_address(
        &self,
        _port: NetworkPortId,
        _address: Ipv4Cidr,
    ) -> Result<(), NetworkControlError> {
        Err(NetworkControlError::BackendFault)
    }

    async fn clear_addresses(&self, _port: NetworkPortId) -> Result<(), NetworkControlError> {
        Err(NetworkControlError::BackendFault)
    }

    async fn list_addresses(
        &self,
        _port: NetworkPortId,
    ) -> Result<alloc::vec::Vec<Ipv4Cidr>, NetworkControlError> {
        Err(NetworkControlError::BackendFault)
    }

    async fn mac_address(&self, _port: NetworkPortId) -> Result<MacAddress, NetworkControlError> {
        Err(NetworkControlError::BackendFault)
    }

    async fn set_gateway(
        &self,
        _port: NetworkPortId,
        _gateway: Ipv4Address,
    ) -> Result<(), NetworkControlError> {
        Err(NetworkControlError::BackendFault)
    }

    async fn add_route(
        &self,
        _port: NetworkPortId,
        _route: Ipv4Route,
    ) -> Result<(), NetworkControlError> {
        Err(NetworkControlError::BackendFault)
    }

    async fn remove_route(
        &self,
        _port: NetworkPortId,
        _route: Ipv4Route,
    ) -> Result<(), NetworkControlError> {
        Err(NetworkControlError::BackendFault)
    }

    async fn clear_routes(&self, _port: NetworkPortId) -> Result<(), NetworkControlError> {
        Err(NetworkControlError::BackendFault)
    }

    async fn list_routes(
        &self,
        _port: NetworkPortId,
    ) -> Result<alloc::vec::Vec<Ipv4Route>, NetworkControlError> {
        Err(NetworkControlError::BackendFault)
    }
}

fn bench_ping_error() -> PingError {
    PingError {
        kind: PingErrorKind::Unavailable,
        detail: NetworkErrorDetail::NetworkServiceUnavailable,
    }
}

fn bench_dns_error() -> DnsError {
    DnsError {
        kind: DnsErrorKind::Unavailable,
        detail: NetworkErrorDetail::NetworkServiceUnavailable,
    }
}

fn bench_tcp_error() -> TcpError {
    TcpError {
        kind: TcpErrorKind::Unavailable,
        detail: NetworkErrorDetail::NetworkServiceUnavailable,
    }
}

fn bench_udp_error() -> UdpError {
    UdpError {
        kind: UdpErrorKind::Unavailable,
        detail: NetworkErrorDetail::NetworkServiceUnavailable,
    }
}
