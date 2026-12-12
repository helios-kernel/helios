#![cfg(feature = "runtime")]

helios_hal::critical_section::set_local_interrupt_mask_impl!(
    helios_hal::critical_section::NoopInterruptMask
);

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use bytes::Bytes;
use core::future::Future;
use core::num::NonZeroU32;
use core::ops::ControlFlow;
use core::task::{Context, Poll, Waker};
use helios_hal::vmm::PageFlags;
use helios_linux::abi::{Abi, Operation};
use helios_linux::syscall::{
    Call, Clock, ConnectProgress, Denied, EAGAIN, EINPROGRESS, ENOTCONN, ENOTSOCK, EPIPE,
    EPROTONOSUPPORT, IpAddr, MapError, MemoryFault, MemoryTotals, Network, Process, Region,
    ResourceUnixRegistry, Resources, SocketAddr, SocketReady, SpawnError, SpawnedThread, Stdio,
    Stream, System, Thread, UserMemory, UtsField, VirtualMemory, WriteError, dispatch,
};
use helios_unix::{
    OwnedTcpListener, OwnedTcpStream, OwnedUdpSocket, SocketLimits, SocketNetwork,
    UnixSocketRegistry,
};
use spin::Mutex;

extern crate alloc;

fn drive<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut future = core::pin::pin!(future);
    for _ in 0..64 {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return value;
        }
    }
    panic!("test future did not complete")
}

#[derive(Clone)]
struct Memory(Vec<u8>);

impl Memory {
    fn new(size: usize) -> Self {
        Self(vec![0; size])
    }

    fn read(&self, address: u64, output: &mut [u8]) -> Result<(), MemoryFault> {
        let start = usize::try_from(address).map_err(|_| MemoryFault)?;
        let end = start.checked_add(output.len()).ok_or(MemoryFault)?;
        if end > self.0.len() {
            return Err(MemoryFault);
        }
        output.copy_from_slice(&self.0[start..end]);
        Ok(())
    }

    fn check_writable(&self, address: u64, length: usize) -> Result<(), MemoryFault> {
        let start = usize::try_from(address).map_err(|_| MemoryFault)?;
        let end = start.checked_add(length).ok_or(MemoryFault)?;
        if end <= self.0.len() {
            Ok(())
        } else {
            Err(MemoryFault)
        }
    }

    fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryFault> {
        let start = usize::try_from(address).map_err(|_| MemoryFault)?;
        let end = start.checked_add(bytes.len()).ok_or(MemoryFault)?;
        if end > self.0.len() {
            return Err(MemoryFault);
        }
        self.0[start..end].copy_from_slice(bytes);
        Ok(())
    }
}

impl UserMemory for Memory {
    async fn read(&self, address: u64, output: &mut [u8]) -> Result<(), MemoryFault> {
        Self::read(self, address, output)
    }

    async fn check_writable(&self, address: u64, length: usize) -> Result<(), MemoryFault> {
        Self::check_writable(self, address, length)
    }

    async fn write(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryFault> {
        Self::write(self, address, bytes)
    }

    async fn atomic_load_u32(&self, address: u64) -> Result<u32, MemoryFault> {
        self.try_atomic_load_u32(address)?.ok_or(MemoryFault)
    }

    fn try_atomic_load_u32(&self, address: u64) -> Result<Option<u32>, MemoryFault> {
        let mut raw = [0; 4];
        Self::read(self, address, &mut raw)?;
        Ok(Some(u32::from_le_bytes(raw)))
    }

    async fn atomic_store_u32(&mut self, address: u64, value: u32) -> Result<(), MemoryFault> {
        Self::write(self, address, &value.to_le_bytes())
    }

    async fn atomic_compare_exchange_u32(
        &mut self,
        address: u64,
        expected: u32,
        desired: u32,
    ) -> Result<Result<u32, u32>, MemoryFault> {
        let cur = self.atomic_load_u32(address).await?;
        if cur == expected {
            self.atomic_store_u32(address, desired).await?;
            Ok(Ok(cur))
        } else {
            Ok(Err(cur))
        }
    }
}

impl VirtualMemory for Memory {
    fn lowest_address(&self) -> u64 {
        0x1000
    }
    fn map_anywhere(&mut self, _: u64, _: u64, _: PageFlags) -> Result<u64, MapError> {
        Err(MapError::OutOfMemory)
    }
    fn map_at(&mut self, _: u64, _: u64, _: PageFlags) -> Result<(), MapError> {
        Err(MapError::OutOfMemory)
    }
    fn unmap(&mut self, _: u64, _: u64) {}
    fn protect(&mut self, _: u64, _: u64, _: PageFlags) -> Result<(), MapError> {
        Ok(())
    }
    fn discard(&mut self, _: u64, _: u64) {}
    fn remap(&mut self, _: u64, _: u64, _: u64, _: u64) -> Result<(), MapError> {
        Err(MapError::OutOfMemory)
    }
    fn region(&self, _: u64, _: u64) -> Option<Region> {
        None
    }
    fn free_range(&self, _: u64, _: u64) -> Option<u64> {
        None
    }
}

struct NoThread;
impl<R: Resources> Thread<R> for NoThread {
    fn thread_pointer(&self) -> u64 {
        0
    }
    fn set_thread_pointer(&mut self, _: u64) -> Result<(), Denied> {
        Ok(())
    }
    fn stack_pointer(&self) -> u64 {
        0
    }
    fn spawn_thread(&mut self, _: Process<R>, _: SpawnedThread) -> Result<(), SpawnError> {
        Err(SpawnError::Busy)
    }
}

type MulticastJoin = ([u8; 4], [u8; 4]);

#[derive(Clone)]
struct MockNet {
    allow_tcp: bool,
    allow_udp: bool,
    allow_priv_bind: bool,
    allow_multicast: bool,
    tcp_writable: bool,
    tcp_hangup: bool,
    tcp_error: bool,
    connect_state: Arc<Mutex<ConnectProgress>>,
    multicast_joins: Arc<Mutex<Vec<MulticastJoin>>>,
    udp_queue: Arc<Mutex<Vec<(Bytes, SocketAddr, usize)>>>,
    udp_pktinfo_queue: Arc<Mutex<Vec<helios_linux::syscall::UdpRecvPacket>>>,
    udp_errqueue: Arc<Mutex<Vec<helios_linux::syscall::UdpRecvError>>>,
    udp_recverr_flags: Arc<Mutex<(bool, bool)>>,
    udp_pmtu_mode: Arc<Mutex<Option<helios_unix::PmtuDiscoverMode>>>,
    udp_connected_mtu: Arc<Mutex<Option<u32>>>,
    udp_last_send_info: Arc<Mutex<Option<helios_linux::syscall::UdpSendInfo>>>,
    last_udp_timeout: Arc<Mutex<Option<u64>>>,
    next_udp_id: Arc<core::sync::atomic::AtomicU64>,
    live_udp: Arc<Mutex<Vec<u64>>>,
    yield_udp_bind: Arc<core::sync::atomic::AtomicBool>,
    unix_registry: UnixSocketRegistry<Self, core::convert::Infallible, u64, helios_unix::NoInotify>,
    unix_vfs: Arc<Mutex<BTreeMap<String, (u64, bool)>>>,
    next_unix_inode: Arc<core::sync::atomic::AtomicU64>,
}

impl Default for MockNet {
    fn default() -> Self {
        Self {
            allow_tcp: false,
            allow_udp: false,
            allow_priv_bind: false,
            allow_multicast: false,
            tcp_writable: true,
            tcp_hangup: false,
            tcp_error: false,
            connect_state: Arc::new(Mutex::new(ConnectProgress::Pending)),
            multicast_joins: Arc::new(Mutex::new(Vec::new())),
            udp_queue: Arc::new(Mutex::new(Vec::new())),
            udp_pktinfo_queue: Arc::new(Mutex::new(Vec::new())),
            udp_errqueue: Arc::new(Mutex::new(Vec::new())),
            udp_recverr_flags: Arc::new(Mutex::new((false, false))),
            udp_pmtu_mode: Arc::new(Mutex::new(None)),
            udp_connected_mtu: Arc::new(Mutex::new(None)),
            udp_last_send_info: Arc::new(Mutex::new(None)),
            last_udp_timeout: Arc::new(Mutex::new(None)),
            next_udp_id: Arc::new(core::sync::atomic::AtomicU64::new(3)),
            live_udp: Arc::new(Mutex::new(Vec::new())),
            yield_udp_bind: Arc::new(core::sync::atomic::AtomicBool::new(false)),
            unix_registry: UnixSocketRegistry::new(),
            unix_vfs: Arc::new(Mutex::new(BTreeMap::new())),
            next_unix_inode: Arc::new(core::sync::atomic::AtomicU64::new(100)),
        }
    }
}

struct YieldOnce(bool);
impl Future for YieldOnce {
    type Output = ();
    fn poll(mut self: core::pin::Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            Poll::Pending
        }
    }
}

impl SocketNetwork for MockNet {
    type TcpStream = u64;
    type TcpListener = u64;
    type UdpSocket = u64;
    type PacketSocket = u64;
    type Address = IpAddr;
    const LIMITS: SocketLimits = SocketLimits {
        receive_buffer_bytes: 256 * 1024,
        send_buffer_bytes: 256 * 1024,
        default_hop_limit: 64,
    };
    fn tcp_close(&self, _: u64) {}
    fn tcp_listener_close(&self, _: u64) {}
    fn udp_close(&self, id: u64) {
        self.live_udp.lock().retain(|&live| live != id);
    }
    fn packet_close(&self, _: u64) {}
}

struct MockResources;
impl Resources for MockResources {
    type File = core::convert::Infallible;
    type Network = MockNet;
    type Data = u64;
    type Inotify = helios_unix::NoInotify;
}

struct Platform {
    net: MockNet,
    now: u64,
}

impl Stdio for Platform {
    async fn write(&mut self, _: Stream, bytes: &[u8]) -> Result<usize, WriteError> {
        Ok(bytes.len())
    }
    async fn read_input(&mut self, _: usize) -> Result<Bytes, Denied> {
        Ok(Bytes::new())
    }
}

impl helios_linux::syscall::Filesystem<MockResources> for Platform {}
impl helios_linux::syscall::Tty for Platform {}
impl helios_linux::syscall::Drm<MockResources> for Platform {}
fn mock_normalize_path(cwd: &str, path: &str) -> String {
    let mut parts = Vec::new();
    if !path.starts_with('/') {
        for seg in cwd.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                s => parts.push(s),
            }
        }
    }
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        String::from("/")
    } else {
        let mut out = String::new();
        for s in parts {
            out.push('/');
            out.push_str(s);
        }
        out
    }
}

impl helios_linux::syscall::UnixBridge<MockResources> for Platform {
    fn unix_socket_registry(&self) -> Option<&ResourceUnixRegistry<MockResources>> {
        Some(&self.net.unix_registry)
    }

    async fn bind_unix_socket_path(
        &self,
        cwd: &str,
        path: &str,
        _umask: u32,
        _creds: &helios_linux::syscall::Credentials,
    ) -> Result<(u64, u64), u64> {
        let norm = mock_normalize_path(cwd, path);
        let mut vfs = self.net.unix_vfs.lock();
        if vfs.contains_key(&norm) {
            return Err(98); // EADDRINUSE
        }
        let ino = self
            .net
            .next_unix_inode
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        vfs.insert(norm, (ino, true));
        Ok((1, ino))
    }

    async fn lookup_unix_socket_path(
        &self,
        cwd: &str,
        path: &str,
        _creds: &helios_linux::syscall::Credentials,
    ) -> Result<(u64, u64), u64> {
        let norm = mock_normalize_path(cwd, path);
        let vfs = self.net.unix_vfs.lock();
        match vfs.get(&norm) {
            Some(&(ino, true)) => Ok((1, ino)),
            Some(&(_, false)) => Err(111), // ECONNREFUSED
            None => Err(2),                // ENOENT
        }
    }
}

impl Clock for Platform {
    fn now_nanos(&self) -> u64 {
        self.now
    }
    async fn sleep_until(&self, _: u64) {}
}

impl System for Platform {
    fn realtime_nanos(&self) -> u64 {
        0
    }
    fn set_realtime_nanos(&mut self, _: u64) -> Result<(), Denied> {
        Err(Denied)
    }
    fn cpu_nanos(&self) -> u64 {
        0
    }
    fn process_cpu_nanos(&self) -> u64 {
        0
    }
    fn processor_count(&self) -> u32 {
        1
    }
    fn fill_random(&mut self, out: &mut [u8]) {
        out.fill(0x5a);
    }
    fn memory(&self) -> MemoryTotals {
        MemoryTotals {
            total_bytes: 1024 * 1024,
            free_bytes: 512 * 1024,
        }
    }
    fn process_count(&self) -> u32 {
        1
    }
    fn kernel_version(&self) -> &str {
        "#1 Helios test"
    }
    fn hostname(&self) -> UtsField {
        UtsField::from_bytes(b"helios").unwrap()
    }
    fn domainname(&self) -> UtsField {
        UtsField::from_bytes(b"(none)").unwrap()
    }
    fn set_hostname(&mut self, _: UtsField) -> Result<(), Denied> {
        Err(Denied)
    }
    fn set_domainname(&mut self, _: UtsField) -> Result<(), Denied> {
        Err(Denied)
    }
}

impl Network<MockNet> for Platform {
    fn to_ip(&self, address: IpAddr) -> IpAddr {
        address
    }
    fn encode_ip(&self, ip: IpAddr) -> IpAddr {
        ip
    }
    fn check_tcp_open(&self) -> Result<(), u64> {
        if self.net.allow_tcp { Ok(()) } else { Err(13) }
    }
    fn check_udp_open(&self) -> Result<(), u64> {
        if self.net.allow_udp { Ok(()) } else { Err(13) }
    }
    fn check_tcp_bind(&self, local_port: u16) -> Result<(), u64> {
        self.check_tcp_open()?;
        if local_port != 0 && local_port < 1024 && !self.net.allow_priv_bind {
            return Err(13);
        }
        Ok(())
    }
    fn check_udp_bind(&self, local_port: u16) -> Result<(), u64> {
        self.check_udp_open()?;
        if local_port != 0 && local_port < 1024 && !self.net.allow_priv_bind {
            return Err(13);
        }
        Ok(())
    }
    async fn tcp_listen(
        &self,
        local: SocketAddr,
        _: u16,
        _: u8,
    ) -> Result<(Arc<OwnedTcpListener<MockNet>>, u16), u64> {
        self.check_tcp_bind(local.port)?;
        let port = if local.port == 0 { 42000 } else { local.port };
        Ok((OwnedTcpListener::new(self.net.clone(), 1), port))
    }
    async fn tcp_connect_start(
        &self,
        _: SocketAddr,
        _: u16,
        _: u8,
    ) -> Result<(Arc<OwnedTcpStream<MockNet>>, ConnectProgress), u64> {
        self.check_tcp_open()?;
        let state = *self.net.connect_state.lock();
        Ok((OwnedTcpStream::new(self.net.clone(), 2), state))
    }
    async fn tcp_connect_poll(&self, _: u64) -> Result<ConnectProgress, u64> {
        Ok(*self.net.connect_state.lock())
    }
    fn tcp_local_endpoint(&self, _: u64) -> Result<Option<SocketAddr>, u64> {
        Ok(Some(SocketAddr {
            ip: IpAddr::V4([127, 0, 0, 1]),
            port: 43000,
        }))
    }
    async fn tcp_readiness(&self, _: u64) -> Result<SocketReady, u64> {
        Ok(SocketReady {
            readable: true,
            writable: self.net.tcp_writable,
            hangup: self.net.tcp_hangup,
            error: self.net.tcp_error,
        })
    }
    async fn udp_bind(
        &self,
        local: SocketAddr,
        _: u8,
    ) -> Result<(Arc<OwnedUdpSocket<MockNet>>, u16), u64> {
        self.check_udp_bind(local.port)?;
        if self
            .net
            .yield_udp_bind
            .load(core::sync::atomic::Ordering::Acquire)
        {
            YieldOnce(false).await;
        }
        let port = if local.port == 0 { 44000 } else { local.port };
        let id = self
            .net
            .next_udp_id
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        self.net.live_udp.lock().push(id);
        Ok((OwnedUdpSocket::new(self.net.clone(), id), port))
    }
    fn udp_connect(&self, id: u64, _: SocketAddr) -> Result<(), u64> {
        self.check_udp_open()?;
        if !self.net.live_udp.lock().contains(&id) {
            return Err(100); // ENETDOWN
        }
        Ok(())
    }
    fn udp_disconnect(&self, _: u64) -> Result<(), u64> {
        self.check_udp_open()
    }
    fn udp_set_recverr(&self, _: u64, ipv6: bool, enabled: bool) -> Result<(), u64> {
        let mut flags = self.net.udp_recverr_flags.lock();
        if ipv6 {
            flags.1 = enabled;
        } else {
            flags.0 = enabled;
        }
        if !enabled {
            self.net.udp_errqueue.lock().clear();
        }
        Ok(())
    }
    fn udp_set_pmtu_discover(
        &self,
        _: u64,
        mode: helios_unix::PmtuDiscoverMode,
    ) -> Result<(), u64> {
        *self.net.udp_pmtu_mode.lock() = Some(mode);
        Ok(())
    }
    fn udp_mtu(&self, _: u64) -> Result<Option<u32>, u64> {
        Ok(*self.net.udp_connected_mtu.lock())
    }
    async fn udp_send(&self, id: u64, _: SocketAddr, bytes: &[u8], _: u64) -> Result<usize, u64> {
        self.check_udp_open()?;
        if !self.net.live_udp.lock().contains(&id) {
            return Err(100); // ENETDOWN
        }
        Ok(bytes.len())
    }
    async fn udp_send_with_info(
        &self,
        id: u64,
        remote: SocketAddr,
        info: helios_linux::syscall::UdpSendInfo,
        bytes: &[u8],
        timeout_nanos: u64,
    ) -> Result<usize, u64> {
        *self.net.udp_last_send_info.lock() = Some(info);
        self.udp_send(id, remote, bytes, timeout_nanos).await
    }
    async fn udp_receive(
        &self,
        _: u64,
        max_bytes: u32,
        timeout_nanos: u64,
        _: bool,
    ) -> Result<Option<(Bytes, SocketAddr, usize)>, u64> {
        self.check_udp_open()?;
        *self.net.last_udp_timeout.lock() = Some(timeout_nanos);
        let mut queue = self.net.udp_queue.lock();
        if queue.is_empty() {
            return Err(110); // ETIMEDOUT -> mapped to EAGAIN
        }
        let (bytes, peer, original_len) = queue.remove(0);
        let take = (max_bytes as usize).min(bytes.len());
        Ok(Some((bytes.slice(..take), peer, original_len)))
    }
    async fn udp_receive_with_pktinfo(
        &self,
        socket: u64,
        max_bytes: u32,
        timeout_nanos: u64,
        peek: bool,
    ) -> Result<Option<helios_linux::syscall::UdpRecvPacket>, u64> {
        self.check_udp_open()?;
        if !self.net.udp_pktinfo_queue.lock().is_empty() {
            let mut pkt = if peek {
                self.net.udp_pktinfo_queue.lock()[0].clone()
            } else {
                self.net.udp_pktinfo_queue.lock().remove(0)
            };
            let take = (max_bytes as usize).min(pkt.data.len());
            pkt.data = pkt.data.slice(..take);
            return Ok(Some(pkt));
        }
        Ok(self
            .udp_receive(socket, max_bytes, timeout_nanos, peek)
            .await?
            .map(
                |(data, peer, original_len)| helios_linux::syscall::UdpRecvPacket {
                    data,
                    peer,
                    original_len,
                    pktinfo: None,
                },
            ))
    }
    async fn udp_recv_errqueue(
        &self,
        _: u64,
        max_bytes: u32,
        peek: bool,
    ) -> Result<Option<helios_linux::syscall::UdpRecvError>, u64> {
        self.check_udp_open()?;
        let mut errq = self.net.udp_errqueue.lock();
        if errq.is_empty() {
            return Ok(None);
        }
        let mut entry = if peek {
            errq[0].clone()
        } else {
            errq.remove(0)
        };
        let take = (max_bytes as usize).min(entry.payload.len());
        entry.payload = entry.payload.slice(..take);
        Ok(Some(entry))
    }
    async fn udp_readiness(&self, _: u64) -> Result<SocketReady, u64> {
        self.check_udp_open()?;
        Ok(SocketReady {
            readable: !self.net.udp_queue.lock().is_empty()
                || !self.net.udp_pktinfo_queue.lock().is_empty(),
            writable: true,
            hangup: false,
            error: !self.net.udp_errqueue.lock().is_empty(),
        })
    }
    fn check_multicast_v4(&self) -> Result<(), u64> {
        if !self.net.allow_multicast {
            return Err(13);
        }
        self.check_udp_open()
    }
    async fn udp_join_multicast_v4(
        &self,
        _: u64,
        group: [u8; 4],
        interface: [u8; 4],
    ) -> Result<(), u64> {
        if !self.net.allow_multicast {
            return Err(13);
        }
        self.net.multicast_joins.lock().push((group, interface));
        Ok(())
    }
    async fn udp_leave_multicast_v4(&self, _: u64, _: [u8; 4], _: [u8; 4]) -> Result<(), u64> {
        if !self.net.allow_multicast {
            return Err(13);
        }
        Ok(())
    }
    fn check_multicast_v6(&self) -> Result<(), u64> {
        if !self.net.allow_multicast {
            return Err(13);
        }
        self.check_udp_open()
    }
}

fn syscall_num(abi: Abi, op: Operation) -> u64 {
    for n in 0..500u64 {
        if abi.operation(n) == op {
            return n;
        }
    }
    panic!("missing syscall number for {op:?} on {abi:?}")
}

fn call_op(
    process: &mut Process<MockResources>,
    abi: Abi,
    op: Operation,
    arguments: [u64; 6],
    memory: &mut Memory,
    platform: &mut Platform,
) -> u64 {
    let call = Call {
        number: syscall_num(abi, op),
        arguments,
    };
    let mut thread = NoThread;
    match drive(dispatch(process, call, memory, &mut thread, platform)) {
        ControlFlow::Continue(helios_linux::syscall::SyscallOutcome::Return(value)) => value,
        ControlFlow::Continue(other) => panic!("unexpected syscall outcome: {other:?}"),
        ControlFlow::Break(exit) => panic!("unexpected exit: {exit:?}"),
    }
}

fn new_process(abi: Abi) -> Process<MockResources> {
    Process::new(abi, NonZeroU32::new(1).unwrap(), 0x10_0000)
}

#[test]
fn socket_syscall_numbers_match_both_abis() {
    let cases = [
        (Operation::Sendfile, 40, 71),
        (Operation::Socket, 41, 198),
        (Operation::Socketpair, 53, 199),
        (Operation::Bind, 49, 200),
        (Operation::Listen, 50, 201),
        (Operation::Accept, 43, 202),
        (Operation::Accept4, 288, 242),
        (Operation::Connect, 42, 203),
        (Operation::Getsockname, 51, 204),
        (Operation::Getpeername, 52, 205),
        (Operation::Sendto, 44, 206),
        (Operation::Recvfrom, 45, 207),
        (Operation::Setsockopt, 54, 208),
        (Operation::Getsockopt, 55, 209),
        (Operation::Shutdown, 48, 210),
        (Operation::Sendmsg, 46, 211),
        (Operation::Recvmsg, 47, 212),
        (Operation::Sendmmsg, 307, 269),
        (Operation::Recvmmsg, 299, 243),
    ];
    for (op, x86, arm) in cases {
        assert_eq!(Abi::X86_64.operation(x86), op);
        assert_eq!(Abi::Aarch64.operation(arm), op);
    }
}

#[test]
fn authority_denials_return_eacces_even_for_uid_zero() {
    for abi in [Abi::X86_64, Abi::Aarch64] {
        let mut proc = new_process(abi);
        let mut mem = Memory::new(4096);
        let mut plat = Platform {
            net: MockNet {
                allow_tcp: false,
                allow_udp: false,
                allow_priv_bind: false,
                allow_multicast: false,
                ..Default::default()
            },
            now: 0,
        };
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Socket,
                [2, 1, 0, 0, 0, 0],
                &mut mem,
                &mut plat
            ),
            13u64.wrapping_neg()
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Socket,
                [2, 2, 0, 0, 0, 0],
                &mut mem,
                &mut plat
            ),
            13u64.wrapping_neg()
        );

        // Allow TCP/UDP without privileged bind or multicast.
        plat.net.allow_tcp = true;
        plat.net.allow_udp = true;
        let tcp_fd = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [2, 1, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        assert_eq!(tcp_fd, 3);
        // Bind to privileged port 80 -> EACCES.
        let mut sa = [0u8; 16];
        sa[0..2].copy_from_slice(&2u16.to_le_bytes());
        sa[2..4].copy_from_slice(&80u16.to_be_bytes());
        sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
        mem.write(64, &sa).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Bind,
                [tcp_fd, 64, 16, 0, 0, 0],
                &mut mem,
                &mut plat
            ),
            13u64.wrapping_neg()
        );

        // UDP multicast join without MulticastCap -> EACCES.
        let udp_fd = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [2, 2, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        mem.write(128, &[224, 0, 0, 251, 0, 0, 0, 0]).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Setsockopt,
                [udp_fd, 0, 35, 128, 8, 0],
                &mut mem,
                &mut plat
            ),
            13u64.wrapping_neg()
        );
    }
}

#[test]
fn nonblocking_connect_transitions_through_einprogress_epoll_and_so_error() {
    for abi in [Abi::X86_64, Abi::Aarch64] {
        let mut proc = new_process(abi);
        let mut mem = Memory::new(4096);
        let mut plat = Platform {
            net: MockNet {
                allow_tcp: true,
                allow_udp: true,
                allow_priv_bind: false,
                allow_multicast: true,
                connect_state: Arc::new(Mutex::new(ConnectProgress::Pending)),
                multicast_joins: Arc::new(Mutex::new(Vec::new())),
                ..Default::default()
            },
            now: 0,
        };
        // socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0)
        let fd = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [2, 1 | 0x0800, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        assert_eq!(fd, 3);

        let mut sa = [0u8; 16];
        sa[0..2].copy_from_slice(&2u16.to_le_bytes());
        sa[2..4].copy_from_slice(&8080u16.to_be_bytes());
        sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
        mem.write(64, &sa).unwrap();

        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Connect,
                [fd, 64, 16, 0, 0, 0],
                &mut mem,
                &mut plat
            ),
            EINPROGRESS.wrapping_neg()
        );

        // epoll_wait(timeout=0) sees nothing while Pending.
        let ep = call_op(
            &mut proc,
            abi,
            Operation::EpollCreate1,
            [0; 6],
            &mut mem,
            &mut plat,
        );
        let mut ev = [0u8; 16];
        ev[0..4].copy_from_slice(&0x004u32.to_le_bytes()); // EPOLLOUT
        ev[abi.epoll_data_offset()..abi.epoll_data_offset() + 8].copy_from_slice(&fd.to_le_bytes());
        mem.write(128, &ev).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::EpollCtl,
                [ep, 1, fd, 128, 0, 0],
                &mut mem,
                &mut plat
            ),
            0
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::EpollPwait,
                [ep, 256, 1, 0, 0, 0],
                &mut mem,
                &mut plat
            ),
            0
        );

        // Complete the handshake -> epoll_wait reports EPOLLOUT and SO_ERROR is 0.
        *plat.net.connect_state.lock() = ConnectProgress::Connected;
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::EpollPwait,
                [ep, 256, 1, 0, 0, 0],
                &mut mem,
                &mut plat
            ),
            1
        );
        let mut out_ev = [0u8; 4];
        mem.read(256, &mut out_ev).unwrap();
        assert_eq!(u32::from_le_bytes(out_ev), 0x004);

        mem.write(320, &4u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Getsockopt,
                [fd, 1, 4, 300, 320, 0],
                &mut mem,
                &mut plat
            ),
            0
        );
        let mut so_err = [0u8; 4];
        mem.read(300, &mut so_err).unwrap();
        assert_eq!(i32::from_le_bytes(so_err), 0);

        // IPv6 multicast returns EOPNOTSUPP (95) when multicast authority is granted.
        let udp_fd = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [10, 2, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Setsockopt,
                [udp_fd, 41, 20, 400, 20, 0],
                &mut mem,
                &mut plat
            ),
            95u64.wrapping_neg()
        );

        // Bad protocol and ENOTSOCK checks.
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Socket,
                [2, 1, 17, 0, 0, 0],
                &mut mem,
                &mut plat
            ),
            EPROTONOSUPPORT.wrapping_neg()
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Listen,
                [ep, 1, 0, 0, 0, 0],
                &mut mem,
                &mut plat
            ),
            ENOTSOCK.wrapping_neg()
        );
    }
}

#[test]
fn socketpair_supports_nonblocking_peek_shutdown_and_pipe_sendfile() {
    let mut proc = new_process(Abi::X86_64);
    let mut mem = Memory::new(4096);
    let mut plat = Platform {
        net: MockNet::default(),
        now: 0,
    };
    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Socketpair,
            [1, 1 | 0x0800, 0, 64, 0, 0],
            &mut mem,
            &mut plat,
        ),
        0
    );
    let mut fds = [0u8; 8];
    mem.read(64, &mut fds).unwrap();
    let fd0 = i32::from_le_bytes(fds[0..4].try_into().unwrap()) as u64;
    let fd1 = i32::from_le_bytes(fds[4..8].try_into().unwrap()) as u64;

    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Recvfrom,
            [fd1, 128, 16, 0, 0, 0],
            &mut mem,
            &mut plat
        ),
        EAGAIN.wrapping_neg()
    );
    mem.write(200, b"hello").unwrap();
    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Sendto,
            [fd0, 200, 5, 0, 0, 0],
            &mut mem,
            &mut plat
        ),
        5
    );
    // Peek leaves bytes intact.
    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Recvfrom,
            [fd1, 128, 5, 0x02, 0, 0],
            &mut mem,
            &mut plat
        ),
        5
    );
    let mut out = [0u8; 5];
    mem.read(128, &mut out).unwrap();
    assert_eq!(&out, b"hello");
    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Read,
            [fd1, 140, 5, 0, 0, 0],
            &mut mem,
            &mut plat
        ),
        5
    );
    mem.read(140, &mut out).unwrap();
    assert_eq!(&out, b"hello");

    // Shutdown write -> send returns EPIPE and peer reads EOF.
    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Shutdown,
            [fd0, 1, 0, 0, 0, 0],
            &mut mem,
            &mut plat
        ),
        0
    );
    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Sendto,
            [fd0, 200, 1, 0, 0, 0],
            &mut mem,
            &mut plat
        ),
        EPIPE.wrapping_neg()
    );
    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Read,
            [fd1, 140, 5, 0, 0, 0],
            &mut mem,
            &mut plat
        ),
        0
    );
    // getpeername on unconnected UDP -> ENOTCONN.
    plat.net.allow_udp = true;
    let udp = call_op(
        &mut proc,
        Abi::X86_64,
        Operation::Socket,
        [2, 2, 0, 0, 0, 0],
        &mut mem,
        &mut plat,
    );
    mem.write(300, &16u32.to_le_bytes()).unwrap();
    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Getpeername,
            [udp, 256, 300, 0, 0, 0],
            &mut mem,
            &mut plat
        ),
        ENOTCONN.wrapping_neg()
    );
}

#[test]
fn udp_recvmsg_sets_msg_trunc_and_recvmmsg_enforces_timeout_and_multicast_u8_options() {
    let mut proc = new_process(Abi::X86_64);
    let mut mem = Memory::new(4096);
    let mut plat = Platform {
        net: MockNet {
            allow_udp: true,
            allow_multicast: true,
            ..Default::default()
        },
        now: 1_000_000,
    };
    let udp = call_op(
        &mut proc,
        Abi::X86_64,
        Operation::Socket,
        [2, 2, 0, 0, 0, 0],
        &mut mem,
        &mut plat,
    );
    let mut sa = [0u8; 16];
    sa[0..2].copy_from_slice(&2u16.to_le_bytes());
    sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
    mem.write(64, &sa).unwrap();
    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Bind,
            [udp, 64, 16, 0, 0, 0],
            &mut mem,
            &mut plat,
        ),
        0
    );

    // 1-byte u8 options for IP_MULTICAST_TTL (33) and IP_MULTICAST_LOOP (34).
    mem.write(96, &[7u8]).unwrap();
    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Setsockopt,
            [udp, 0, 33, 96, 1, 0],
            &mut mem,
            &mut plat,
        ),
        0
    );
    mem.write(97, &[0u8]).unwrap();
    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Setsockopt,
            [udp, 0, 34, 97, 1, 0],
            &mut mem,
            &mut plat,
        ),
        0
    );
    mem.write(104, &4u32.to_le_bytes()).unwrap();
    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Getsockopt,
            [udp, 0, 33, 100, 104, 0],
            &mut mem,
            &mut plat,
        ),
        0
    );
    let mut ttl_out = [0u8; 4];
    mem.read(100, &mut ttl_out).unwrap();
    assert_eq!(i32::from_le_bytes(ttl_out), 7);

    // Queue a 10-byte datagram and receive into a 4-byte iovec without MSG_TRUNC in input flags:
    // recvmsg must return 4 and set MSG_TRUNC (0x20) in msghdr.msg_flags.
    plat.net.udp_queue.lock().push((
        Bytes::from_static(b"0123456789"),
        SocketAddr {
            ip: IpAddr::V4([127, 0, 0, 1]),
            port: 5555,
        },
        10,
    ));
    let mut iov = [0u8; 16];
    iov[0..8].copy_from_slice(&300u64.to_le_bytes());
    iov[8..16].copy_from_slice(&4u64.to_le_bytes());
    mem.write(200, &iov).unwrap();
    let mut hdr = [0u8; 56];
    hdr[16..24].copy_from_slice(&200u64.to_le_bytes());
    hdr[24..32].copy_from_slice(&1u64.to_le_bytes());
    mem.write(400, &hdr).unwrap();
    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Recvmsg,
            [udp, 400, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        ),
        4
    );
    let mut flags_out = [0u8; 4];
    mem.read(448, &mut flags_out).unwrap();
    assert_eq!(u32::from_le_bytes(flags_out) & 0x20, 0x20);
    // Blocking socket with no SO_RCVTIMEO passes u64::MAX (indefinite).
    assert_eq!(*plat.net.last_udp_timeout.lock(), Some(u64::MAX));

    // recvmmsg with a 500ms timespec passes 500_000_000ns and maps ETIMEDOUT -> EAGAIN.
    let mut ts = [0u8; 16];
    ts[0..8].copy_from_slice(&0i64.to_le_bytes());
    ts[8..16].copy_from_slice(&500_000_000i64.to_le_bytes());
    mem.write(600, &ts).unwrap();
    mem.write(700, &hdr).unwrap();
    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Recvmmsg,
            [udp, 700, 1, 0, 600, 0],
            &mut mem,
            &mut plat,
        ),
        EAGAIN.wrapping_neg()
    );
    assert_eq!(*plat.net.last_udp_timeout.lock(), Some(500_000_000));
}

#[test]
fn sendfile_rejects_pipe_inputs_with_espipe_or_einval_without_consuming() {
    let mut proc = new_process(Abi::X86_64);
    let mut mem = Memory::new(4096);
    let mut plat = Platform {
        net: MockNet::default(),
        now: 0,
    };
    // pipe2(fds, O_NONBLOCK)
    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Pipe2,
            [64, 0x0800, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        ),
        0
    );
    let mut pfds = [0u8; 8];
    mem.read(64, &mut pfds).unwrap();
    let pr = i32::from_le_bytes(pfds[0..4].try_into().unwrap()) as u64;
    let pw = i32::from_le_bytes(pfds[4..8].try_into().unwrap()) as u64;

    // Write bytes to pipe, then call sendfile with non-NULL offset -> ESPIPE (29),
    // and NULL offset -> EINVAL (22), without consuming bytes from the pipe.
    mem.write(128, b"keep").unwrap();
    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Write,
            [pw, 128, 4, 0, 0, 0],
            &mut mem,
            &mut plat,
        ),
        4
    );
    mem.write(160, &0i64.to_le_bytes()).unwrap();
    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Sendfile,
            [1, pr, 160, 4, 0, 0],
            &mut mem,
            &mut plat,
        ),
        29u64.wrapping_neg()
    );
    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Sendfile,
            [1, pr, 0, 4, 0, 0],
            &mut mem,
            &mut plat,
        ),
        22u64.wrapping_neg()
    );
    // Bytes are still intact in the pipe.
    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Read,
            [pr, 200, 4, 0, 0, 0],
            &mut mem,
            &mut plat,
        ),
        4
    );
    let mut kept = [0u8; 4];
    mem.read(200, &mut kept).unwrap();
    assert_eq!(&kept, b"keep");
}

#[test]
fn writev_socket_large_unmapped_iovec_returns_efault_without_allocating() {
    let mut proc = new_process(Abi::X86_64);
    let mut mem = Memory::new(4096);
    let mut plat = Platform {
        net: MockNet::default(),
        now: 0,
    };

    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Socketpair,
            [1, 1, 0, 64, 0, 0],
            &mut mem,
            &mut plat,
        ),
        0
    );
    let mut sv = [0u8; 8];
    mem.read(64, &mut sv).unwrap();
    let fd0 = i32::from_le_bytes(sv[0..4].try_into().unwrap()) as u64;

    // One iovec pointing at unmapped memory with a 1 GiB length must fault
    // immediately with EFAULT (14) instead of trying to allocate 1 GiB first.
    let iov_ptr = 128u64;
    mem.write(iov_ptr, &0x1000_0000u64.to_le_bytes()).unwrap();
    mem.write(iov_ptr + 8, &(1u64 << 30).to_le_bytes()).unwrap();
    assert_eq!(
        call_op(
            &mut proc,
            Abi::X86_64,
            Operation::Writev,
            [fd0, iov_ptr, 1, 0, 0, 0],
            &mut mem,
            &mut plat,
        ),
        14u64.wrapping_neg()
    );
}

fn poll_socket_events(
    proc: &mut Process<MockResources>,
    abi: Abi,
    use_poll: bool,
    fd: i32,
    events: u16,
    mem: &mut Memory,
    plat: &mut Platform,
) -> (u64, u16) {
    let mut pollfd = [0u8; 8];
    pollfd[0..4].copy_from_slice(&fd.to_le_bytes());
    pollfd[4..6].copy_from_slice(&events.to_le_bytes());
    mem.write(256, &pollfd).unwrap();
    // Zero timespec for non-blocking ppoll; timeout_ms=0 for poll.
    mem.write(288, &[0u8; 16]).unwrap();
    let ready = if use_poll {
        call_op(proc, abi, Operation::Poll, [256, 1, 0, 0, 0, 0], mem, plat)
    } else {
        call_op(
            proc,
            abi,
            Operation::Ppoll,
            [256, 1, 288, 0, 8, 0],
            mem,
            plat,
        )
    };
    mem.read(256, &mut pollfd).unwrap();
    (ready, u16::from_le_bytes(pollfd[6..8].try_into().unwrap()))
}

#[test]
fn poll_reports_pollrdhup_on_peer_close() {
    const POLLIN: u16 = 0x0001;
    const POLLHUP: u16 = 0x0010;
    const POLLRDHUP: u16 = 0x2000;

    for abi in [Abi::X86_64, Abi::Aarch64] {
        let mut proc = new_process(abi);
        let mut mem = Memory::new(4096);
        let mut plat = Platform {
            net: MockNet {
                allow_tcp: true,
                tcp_hangup: true,
                connect_state: Arc::new(Mutex::new(ConnectProgress::Connected)),
                ..Default::default()
            },
            now: 0,
        };

        // 1. Socketpair peer close exposes POLLRDHUP when requested via ppoll/poll.
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Socketpair,
                [1, 1, 0, 64, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let mut sv = [0u8; 8];
        mem.read(64, &mut sv).unwrap();
        let fd0 = i32::from_le_bytes(sv[0..4].try_into().unwrap());
        let fd1 = i32::from_le_bytes(sv[4..8].try_into().unwrap());
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Close,
                [fd1 as u64, 0, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            poll_socket_events(
                &mut proc,
                abi,
                false,
                fd0,
                POLLIN | POLLRDHUP,
                &mut mem,
                &mut plat
            ),
            (1, POLLIN | POLLHUP | POLLRDHUP)
        );
        assert_eq!(
            poll_socket_events(&mut proc, abi, false, fd0, POLLRDHUP, &mut mem, &mut plat),
            (1, POLLHUP | POLLRDHUP)
        );
        // POLLRDHUP must not leak when the caller only asked for POLLIN.
        assert_eq!(
            poll_socket_events(&mut proc, abi, false, fd0, POLLIN, &mut mem, &mut plat),
            (1, POLLIN | POLLHUP)
        );

        // 2. Connected TCP socket with peer hangup exposes POLLIN | POLLRDHUP.
        let tcp_fd = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [2, 1 | 0x0800, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        ) as i32;
        let mut sa = [0u8; 16];
        sa[0..2].copy_from_slice(&2u16.to_le_bytes());
        sa[2..4].copy_from_slice(&8080u16.to_be_bytes());
        sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
        mem.write(64, &sa).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Connect,
                [tcp_fd as u64, 64, 16, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            poll_socket_events(
                &mut proc,
                abi,
                abi == Abi::X86_64,
                tcp_fd,
                POLLIN | POLLRDHUP,
                &mut mem,
                &mut plat,
            ),
            (1, POLLIN | POLLRDHUP)
        );
    }
}

#[test]
fn poll_reports_pollhup_and_pollerr_on_connected_tcp_reset() {
    const POLLERR: u16 = 0x0008;
    const POLLHUP: u16 = 0x0010;

    for abi in [Abi::X86_64, Abi::Aarch64] {
        // 1. Connected TCP socket that receives a peer RST reports POLLHUP | POLLERR
        // even when `events == 0` (matching Linux `tcp_poll`).
        let mut proc = new_process(abi);
        let mut mem = Memory::new(4096);
        let mut plat = Platform {
            net: MockNet {
                allow_tcp: true,
                tcp_writable: false,
                tcp_hangup: true,
                tcp_error: true,
                connect_state: Arc::new(Mutex::new(ConnectProgress::Connected)),
                ..Default::default()
            },
            now: 0,
        };
        let tcp_fd = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [2, 1 | 0x0800, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        ) as i32;
        let mut sa = [0u8; 16];
        sa[0..2].copy_from_slice(&2u16.to_le_bytes());
        sa[2..4].copy_from_slice(&8080u16.to_be_bytes());
        sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
        mem.write(64, &sa).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Connect,
                [tcp_fd as u64, 64, 16, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            poll_socket_events(
                &mut proc,
                abi,
                abi == Abi::X86_64,
                tcp_fd,
                0,
                &mut mem,
                &mut plat
            ),
            (1, POLLHUP | POLLERR)
        );

        // 2. A graceful bidirectional close reports POLLHUP without POLLERR.
        plat.net.tcp_error = false;
        assert_eq!(
            poll_socket_events(
                &mut proc,
                abi,
                abi == Abi::X86_64,
                tcp_fd,
                0,
                &mut mem,
                &mut plat
            ),
            (1, POLLHUP)
        );
    }
}

#[test]
fn concurrent_udp_lazy_bind_race_uses_winning_socket_handle() {
    struct CaptureThread(Option<Process<MockResources>>);
    impl Thread<MockResources> for CaptureThread {
        fn thread_pointer(&self) -> u64 {
            0
        }
        fn set_thread_pointer(&mut self, _: u64) -> Result<(), Denied> {
            Ok(())
        }
        fn stack_pointer(&self) -> u64 {
            0
        }
        fn spawn_thread(
            &mut self,
            child: Process<MockResources>,
            _: SpawnedThread,
        ) -> Result<(), SpawnError> {
            self.0 = Some(child);
            Ok(())
        }
    }

    fn spawn_sibling(
        proc: &mut Process<MockResources>,
        abi: Abi,
        mem: &mut Memory,
        plat: &mut Platform,
    ) -> Process<MockResources> {
        const CLONE_THREAD_FLAGS: u64 =
            0x0001_0000 | 0x0000_0100 | 0x0000_0200 | 0x0000_0400 | 0x0000_0800;
        let call = Call {
            number: syscall_num(abi, Operation::Clone),
            arguments: [CLONE_THREAD_FLAGS, 0x2000, 0, 0, 0, 0],
        };
        let mut capture = CaptureThread(None);
        match drive(dispatch(proc, call, mem, &mut capture, plat)) {
            ControlFlow::Continue(helios_linux::syscall::SyscallOutcome::Return(tid)) => {
                assert!(tid > 0 && tid < (1u64 << 32), "clone failed: {tid:#x}");
            }
            other => panic!("unexpected clone outcome: {other:?}"),
        }
        capture.0.expect("clone must hand back sibling thread")
    }

    let abi = Abi::Aarch64;
    let mut proc = new_process(abi);
    let mut mem = Memory::new(4096);
    let mut plat = Platform {
        net: MockNet {
            allow_udp: true,
            ..Default::default()
        },
        now: 0,
    };
    let mut sa = [0u8; 16];
    sa[0..2].copy_from_slice(&2u16.to_le_bytes());
    sa[2..4].copy_from_slice(&8080u16.to_be_bytes());
    sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
    mem.write(64, &sa).unwrap();
    mem.write(128, b"ping").unwrap();

    // Case 1: connect() suspends inside lazy udp_bind while a concurrent sendto()
    // binds and installs its socket first. connect() must drop its losing socket
    // and call udp_connect() on the installed handle rather than failing ENETDOWN.
    {
        let fd1 = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [2, 2, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        let mut peer_proc = spawn_sibling(&mut proc, abi, &mut mem, &mut plat);
        let mut peer_mem = mem.clone();
        let mut peer_plat = Platform {
            net: plat.net.clone(),
            now: 0,
        };
        plat.net
            .yield_udp_bind
            .store(true, core::sync::atomic::Ordering::Release);
        let connect_call = Call {
            number: syscall_num(abi, Operation::Connect),
            arguments: [fd1, 64, 16, 0, 0, 0],
        };
        let mut thread1 = NoThread;
        let mut connect_fut = core::pin::pin!(dispatch(
            &mut proc,
            connect_call,
            &mut mem,
            &mut thread1,
            &mut plat
        ));
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(connect_fut.as_mut().poll(&mut cx), Poll::Pending));

        // Concurrent sendto() completes without yielding and installs the bound socket.
        peer_plat
            .net
            .yield_udp_bind
            .store(false, core::sync::atomic::Ordering::Release);
        assert_eq!(
            call_op(
                &mut peer_proc,
                abi,
                Operation::Sendto,
                [fd1, 128, 4, 0, 64, 16],
                &mut peer_mem,
                &mut peer_plat,
            ),
            4
        );
        assert!(matches!(
            connect_fut.as_mut().poll(&mut cx),
            Poll::Ready(ControlFlow::Continue(
                helios_linux::syscall::SyscallOutcome::Return(0)
            ))
        ));
    }

    // Case 2: sendto() suspends inside lazy udp_bind while connect() wins the slot.
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let fd2 = call_op(
        &mut proc,
        abi,
        Operation::Socket,
        [2, 2, 0, 0, 0, 0],
        &mut mem,
        &mut plat,
    );
    let mut peer_proc2 = spawn_sibling(&mut proc, abi, &mut mem, &mut plat);
    let mut peer_mem2 = mem.clone();
    let mut peer_plat2 = Platform {
        net: plat.net.clone(),
        now: 0,
    };
    plat.net
        .yield_udp_bind
        .store(true, core::sync::atomic::Ordering::Release);
    let sendto_call = Call {
        number: syscall_num(abi, Operation::Sendto),
        arguments: [fd2, 128, 4, 0, 64, 16],
    };
    let mut thread2 = NoThread;
    let mut sendto_fut = core::pin::pin!(dispatch(
        &mut proc,
        sendto_call,
        &mut mem,
        &mut thread2,
        &mut plat
    ));
    assert!(matches!(sendto_fut.as_mut().poll(&mut cx), Poll::Pending));

    peer_plat2
        .net
        .yield_udp_bind
        .store(false, core::sync::atomic::Ordering::Release);
    assert_eq!(
        call_op(
            &mut peer_proc2,
            abi,
            Operation::Connect,
            [fd2, 64, 16, 0, 0, 0],
            &mut peer_mem2,
            &mut peer_plat2,
        ),
        0
    );
    assert!(matches!(
        sendto_fut.as_mut().poll(&mut cx),
        Poll::Ready(ControlFlow::Continue(
            helios_linux::syscall::SyscallOutcome::Return(4)
        ))
    ));
}

fn write_msghdr(
    mem: &mut Memory,
    msg_ptr: u64,
    iov_ptr: u64,
    buf_ptr: u64,
    buf_len: u64,
    ctl_ptr: u64,
    ctl_len: u64,
) {
    let mut iov = [0u8; 16];
    iov[0..8].copy_from_slice(&buf_ptr.to_le_bytes());
    iov[8..16].copy_from_slice(&buf_len.to_le_bytes());
    mem.write(iov_ptr, &iov).unwrap();

    let mut hdr = [0u8; 56];
    hdr[16..24].copy_from_slice(&iov_ptr.to_le_bytes());
    hdr[24..32].copy_from_slice(&1u64.to_le_bytes());
    hdr[32..40].copy_from_slice(&ctl_ptr.to_le_bytes());
    hdr[40..48].copy_from_slice(&ctl_len.to_le_bytes());
    mem.write(msg_ptr, &hdr).unwrap();
}

fn encode_scm_rights_cmsg(fds: &[i32]) -> Vec<u8> {
    let cmsg_len = 16usize + fds.len() * 4;
    let space = (cmsg_len + 7) & !7;
    let mut buf = vec![0u8; space];
    buf[0..8].copy_from_slice(&(cmsg_len as u64).to_le_bytes());
    buf[8..12].copy_from_slice(&1i32.to_le_bytes()); // SOL_SOCKET
    buf[12..16].copy_from_slice(&1i32.to_le_bytes()); // SCM_RIGHTS
    for (i, &fd) in fds.iter().enumerate() {
        buf[16 + i * 4..20 + i * 4].copy_from_slice(&fd.to_le_bytes());
    }
    buf
}

fn encode_scm_creds_cmsg(pid: i32, uid: u32, gid: u32) -> [u8; 32] {
    let mut buf = [0u8; 32];
    buf[0..8].copy_from_slice(&28u64.to_le_bytes());
    buf[8..12].copy_from_slice(&1i32.to_le_bytes()); // SOL_SOCKET
    buf[12..16].copy_from_slice(&2i32.to_le_bytes()); // SCM_CREDENTIALS
    buf[16..20].copy_from_slice(&pid.to_le_bytes());
    buf[20..24].copy_from_slice(&uid.to_le_bytes());
    buf[24..28].copy_from_slice(&gid.to_le_bytes());
    buf
}

#[test]
fn af_unix_seqpacket_boundaries_truncation_peek_and_eof() {
    const AF_UNIX: u64 = 1;
    const AF_INET: u64 = 2;
    const SOCK_SEQPACKET: u64 = 5;
    const SOCK_NONBLOCK: u64 = 0x0800;
    const SOCK_CLOEXEC: u64 = 0x80000;
    const MSG_PEEK: u64 = 0x02;
    const MSG_TRUNC: u64 = 0x20;
    const ESOCKTNOSUPPORT: u64 = 94;

    for abi in [Abi::X86_64, Abi::Aarch64] {
        let mut proc = new_process(abi);
        let mut mem = Memory::new(8192);
        let mut plat = Platform {
            net: MockNet::default(),
            now: 0,
        };

        // AF_INET rejects SOCK_SEQPACKET with ESOCKTNOSUPPORT.
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Socket,
                [AF_INET, SOCK_SEQPACKET, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            ESOCKTNOSUPPORT.wrapping_neg()
        );

        // Unbound AF_UNIX SOCK_SEQPACKET reports SO_TYPE == 5 and ENOTCONN on send/recv.
        let unbound = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        assert!(unbound < 100);
        mem.write(64, &4u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Getsockopt,
                [unbound, 1, 3, 60, 64, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let mut so_type = [0u8; 4];
        mem.read(60, &mut so_type).unwrap();
        assert_eq!(i32::from_le_bytes(so_type), 5);
        mem.write(80, b"a").unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Sendto,
                [unbound, 80, 1, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            ENOTCONN.wrapping_neg()
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvfrom,
                [unbound, 80, 1, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            ENOTCONN.wrapping_neg()
        );

        // Connected SOCK_SEQPACKET socketpair.
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Socketpair,
                [
                    AF_UNIX,
                    SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC,
                    0,
                    100,
                    0,
                    0
                ],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let mut sv = [0u8; 8];
        mem.read(100, &mut sv).unwrap();
        let s0 = i32::from_le_bytes(sv[0..4].try_into().unwrap()) as u64;
        let s1 = i32::from_le_bytes(sv[4..8].try_into().unwrap()) as u64;

        // Zero-length packet is delivered distinctly from EAGAIN / EOF.
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Sendto,
                [s0, 128, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvfrom,
                [s1, 128, 16, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvfrom,
                [s1, 128, 16, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            EAGAIN.wrapping_neg()
        );

        // Two packets: MSG_PEEK | MSG_TRUNC reports full length; short recvmsg sets MSG_TRUNC
        // and discards tail so next recv reads packet 2 intact.
        mem.write(200, b"abcdef").unwrap();
        mem.write(220, b"xy").unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Sendto,
                [s0, 200, 6, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            6
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Sendto,
                [s0, 220, 2, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            2
        );

        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvfrom,
                [s1, 300, 3, MSG_PEEK | MSG_TRUNC, 0, 0],
                &mut mem,
                &mut plat,
            ),
            6
        );
        let mut got3 = [0u8; 3];
        mem.read(300, &mut got3).unwrap();
        assert_eq!(&got3, b"abc");

        write_msghdr(&mut mem, 400, 480, 320, 3, 0, 0);
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvmsg,
                [s1, 400, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            3
        );
        mem.read(320, &mut got3).unwrap();
        assert_eq!(&got3, b"abc");
        let mut msg_flags = [0u8; 4];
        mem.read(448, &mut msg_flags).unwrap();
        assert_eq!(u32::from_le_bytes(msg_flags) & 0x20, 0x20);

        // Second packet arrives intact without tail "def".
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvfrom,
                [s1, 340, 16, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            2
        );
        let mut got2 = [0u8; 2];
        mem.read(340, &mut got2).unwrap();
        assert_eq!(&got2, b"xy");

        // Peer shutdown -> EOF (0) and send fails with EPIPE.
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Shutdown,
                [s0, 1, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvfrom,
                [s1, 340, 16, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Sendto,
                [s0, 200, 1, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            EPIPE.wrapping_neg()
        );
    }
}

#[test]
fn af_unix_scm_rights_pipes_cloexec_peek_ctrunc_max_fd_and_rlimit_rollback() {
    const AF_UNIX: u64 = 1;
    const SOCK_STREAM: u64 = 1;
    const SOCK_DGRAM: u64 = 2;
    const SOCK_SEQPACKET: u64 = 5;
    const SOCK_NONBLOCK: u64 = 0x0800;
    const O_CLOEXEC: u64 = 0x80000;
    const F_GETFD: u64 = 1;
    const FD_CLOEXEC: u64 = 1;
    const MSG_PEEK: u64 = 0x02;
    const MSG_CTRUNC: u32 = 0x08;
    const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;
    const EBADF: u64 = 9;
    const EINVAL: u64 = 22;
    const RLIMIT_NOFILE: u64 = 7;

    for abi in [Abi::X86_64, Abi::Aarch64] {
        for sock_type in [SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET] {
            let mut proc = new_process(abi);
            let mut mem = Memory::new(16_384);
            let mut plat = Platform {
                net: MockNet::default(),
                now: 0,
            };

            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Socketpair,
                    [AF_UNIX, sock_type | SOCK_NONBLOCK, 0, 64, 0, 0],
                    &mut mem,
                    &mut plat,
                ),
                0
            );
            let mut sv = [0u8; 8];
            mem.read(64, &mut sv).unwrap();
            let s0 = i32::from_le_bytes(sv[0..4].try_into().unwrap()) as u64;
            let s1 = i32::from_le_bytes(sv[4..8].try_into().unwrap()) as u64;

            // Create a pipe with O_CLOEXEC on sender so we verify sender CLOEXEC is not copied.
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Pipe2,
                    [80, O_CLOEXEC | SOCK_NONBLOCK, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat,
                ),
                0
            );
            let mut pfds = [0u8; 8];
            mem.read(80, &mut pfds).unwrap();
            let pr = i32::from_le_bytes(pfds[0..4].try_into().unwrap());
            let pw = i32::from_le_bytes(pfds[4..8].try_into().unwrap());

            // Send both pipe ends in two separate SCM_RIGHTS cmsgs (merged on receive).
            let mut ctl = encode_scm_rights_cmsg(&[pr]);
            ctl.extend_from_slice(&encode_scm_rights_cmsg(&[pw]));
            mem.write(200, b"hi").unwrap();
            mem.write(300, &ctl).unwrap();
            write_msghdr(&mut mem, 400, 464, 200, 2, 300, ctl.len() as u64);
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Sendmsg,
                    [s0, 400, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat,
                ),
                2
            );

            // 1. MSG_PEEK | MSG_CMSG_CLOEXEC installs cloexec fds while keeping msg queued.
            write_msghdr(&mut mem, 500, 564, 600, 16, 700, 64);
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Recvmsg,
                    [s1, 500, MSG_PEEK | MSG_CMSG_CLOEXEC, 0, 0, 0],
                    &mut mem,
                    &mut plat,
                ),
                2
            );
            let mut rflags = [0u8; 4];
            mem.read(548, &mut rflags).unwrap();
            assert_eq!(
                u32::from_le_bytes(rflags),
                MSG_CMSG_CLOEXEC as u32,
                "MSG_CMSG_CLOEXEC preserved in msg_flags"
            );
            let mut rctl = [0u8; 24];
            mem.read(700, &mut rctl).unwrap();
            assert_eq!(u64::from_le_bytes(rctl[0..8].try_into().unwrap()), 24);
            assert_eq!(i32::from_le_bytes(rctl[8..12].try_into().unwrap()), 1);
            assert_eq!(i32::from_le_bytes(rctl[12..16].try_into().unwrap()), 1);
            let peek_r = i32::from_le_bytes(rctl[16..20].try_into().unwrap());
            let peek_w = i32::from_le_bytes(rctl[20..24].try_into().unwrap());
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Fcntl,
                    [peek_r as u64, F_GETFD, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat,
                ),
                FD_CLOEXEC
            );
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Fcntl,
                    [peek_w as u64, F_GETFD, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat,
                ),
                FD_CLOEXEC
            );

            // 2. Consuming recvmsg without MSG_CMSG_CLOEXEC installs non-cloexec fds
            //    and carries data through the transferred pipe.
            write_msghdr(&mut mem, 500, 564, 620, 16, 764, 64);
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Recvmsg,
                    [s1, 500, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat,
                ),
                2
            );
            mem.read(764, &mut rctl).unwrap();
            let got_r = i32::from_le_bytes(rctl[16..20].try_into().unwrap());
            let got_w = i32::from_le_bytes(rctl[20..24].try_into().unwrap());
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Fcntl,
                    [got_r as u64, F_GETFD, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat,
                ),
                0
            );
            mem.write(900, b"pipe!").unwrap();
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Write,
                    [got_w as u64, 900, 5, 0, 0, 0],
                    &mut mem,
                    &mut plat,
                ),
                5
            );
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Read,
                    [got_r as u64, 920, 5, 0, 0, 0],
                    &mut mem,
                    &mut plat,
                ),
                5
            );
            let mut pipe_out = [0u8; 5];
            mem.read(920, &mut pipe_out).unwrap();
            assert_eq!(&pipe_out, b"pipe!");

            for fd in [peek_r, peek_w, got_r, got_w] {
                assert_eq!(
                    call_op(
                        &mut proc,
                        abi,
                        Operation::Close,
                        [fd as u64, 0, 0, 0, 0, 0],
                        &mut mem,
                        &mut plat,
                    ),
                    0
                );
            }

            // 3. MSG_CTRUNC partial fit (3 fds into 24-byte buf installs 2 fds + MSG_CTRUNC).
            let ctl3 = encode_scm_rights_cmsg(&[pr, pw, pr]);
            mem.write(1000, &ctl3).unwrap();
            write_msghdr(&mut mem, 400, 464, 200, 1, 1000, ctl3.len() as u64);
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Sendmsg,
                    [s0, 400, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat,
                ),
                1
            );
            write_msghdr(&mut mem, 500, 564, 620, 16, 1100, 24);
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Recvmsg,
                    [s1, 500, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat,
                ),
                1
            );
            mem.read(548, &mut rflags).unwrap();
            assert_eq!(u32::from_le_bytes(rflags) & MSG_CTRUNC, MSG_CTRUNC);
            let mut ctl_len_out = [0u8; 8];
            mem.read(540, &mut ctl_len_out).unwrap();
            assert_eq!(u64::from_le_bytes(ctl_len_out), 24);
            mem.read(1100, &mut rctl).unwrap();
            let f0 = i32::from_le_bytes(rctl[16..20].try_into().unwrap());
            let f1 = i32::from_le_bytes(rctl[20..24].try_into().unwrap());
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Close,
                    [f0 as u64, 0, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat
                ),
                0
            );
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Close,
                    [f1 as u64, 0, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat
                ),
                0
            );

            // 4. Faulting msg_control pointer sets MSG_CTRUNC without leaking fds.
            let ctl1 = encode_scm_rights_cmsg(&[pr]);
            mem.write(1000, &ctl1).unwrap();
            write_msghdr(&mut mem, 400, 464, 200, 1, 1000, ctl1.len() as u64);
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Sendmsg,
                    [s0, 400, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat
                ),
                1
            );
            write_msghdr(&mut mem, 500, 564, 620, 16, 0x10_0000, 64);
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Recvmsg,
                    [s1, 500, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat
                ),
                1
            );
            mem.read(548, &mut rflags).unwrap();
            assert_eq!(u32::from_le_bytes(rflags) & MSG_CTRUNC, MSG_CTRUNC);
            mem.read(540, &mut ctl_len_out).unwrap();
            assert_eq!(u64::from_le_bytes(ctl_len_out), 0);
            // Next free fd must still be `f0` (zero leaks).
            let probe = call_op(
                &mut proc,
                abi,
                Operation::Dup,
                [pr as u64, 0, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            );
            assert_eq!(probe as i32, f0);
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Close,
                    [probe, 0, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat
                ),
                0
            );

            // 5. SCM_MAX_FD enforcement (253 ok, 254 -> EINVAL) and invalid fd -> EBADF.
            let bad_fd_ctl = encode_scm_rights_cmsg(&[999]);
            mem.write(2000, &bad_fd_ctl).unwrap();
            write_msghdr(&mut mem, 400, 464, 200, 1, 2000, bad_fd_ctl.len() as u64);
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Sendmsg,
                    [s0, 400, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat
                ),
                EBADF.wrapping_neg()
            );

            let too_many_fds = vec![pr; 254];
            let too_many_ctl = encode_scm_rights_cmsg(&too_many_fds);
            mem.write(2000, &too_many_ctl).unwrap();
            write_msghdr(&mut mem, 400, 464, 200, 1, 2000, too_many_ctl.len() as u64);
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Sendmsg,
                    [s0, 400, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat
                ),
                EINVAL.wrapping_neg()
            );

            let max_fds = vec![pr; 253];
            let max_ctl = encode_scm_rights_cmsg(&max_fds);
            mem.write(2000, &max_ctl).unwrap();
            write_msghdr(&mut mem, 400, 464, 200, 1, 2000, max_ctl.len() as u64);
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Sendmsg,
                    [s0, 400, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat
                ),
                1
            );
            // Drop via 0-len cmsg buffer (MSG_CTRUNC).
            write_msghdr(&mut mem, 500, 564, 620, 16, 0, 0);
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Recvmsg,
                    [s1, 500, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat
                ),
                1
            );
            mem.read(548, &mut rflags).unwrap();
            assert_eq!(u32::from_le_bytes(rflags) & MSG_CTRUNC, MSG_CTRUNC);

            // 6. RLIMIT_NOFILE atomic rollback: leave exactly 1 slot free, send 3 fds,
            //    verify rollback leaves that 1 slot still free and sets MSG_CTRUNC.
            let next_free = f0 as u64;
            let mut rl = [0u8; 16];
            rl[0..8].copy_from_slice(&(next_free + 1).to_le_bytes());
            rl[8..16].copy_from_slice(&4096u64.to_le_bytes());
            mem.write(1500, &rl).unwrap();
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Prlimit64,
                    [0, RLIMIT_NOFILE, 1500, 0, 0, 0],
                    &mut mem,
                    &mut plat,
                ),
                0
            );
            let ctl3 = encode_scm_rights_cmsg(&[pr, pw, pr]);
            mem.write(1000, &ctl3).unwrap();
            write_msghdr(&mut mem, 400, 464, 200, 1, 1000, ctl3.len() as u64);
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Sendmsg,
                    [s0, 400, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat
                ),
                1
            );
            write_msghdr(&mut mem, 500, 564, 620, 16, 1200, 64);
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Recvmsg,
                    [s1, 500, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat
                ),
                1
            );
            mem.read(548, &mut rflags).unwrap();
            assert_eq!(u32::from_le_bytes(rflags) & MSG_CTRUNC, MSG_CTRUNC);
            mem.read(540, &mut ctl_len_out).unwrap();
            assert_eq!(u64::from_le_bytes(ctl_len_out), 0);
            // That 1 free slot must still be completely free (no partial fd leak).
            let slot_check = call_op(
                &mut proc,
                abi,
                Operation::Dup,
                [pr as u64, 0, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            );
            assert_eq!(slot_check, next_free);
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Close,
                    [slot_check, 0, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat
                ),
                0
            );
        }
    }
}

#[test]
fn af_unix_scm_credentials_so_peercred_and_so_passcred() {
    use helios_linux::syscall::{Credentials, Start, standard_streams};

    const AF_UNIX: u64 = 1;
    const SOCK_DGRAM: u64 = 2;
    const SOCK_SEQPACKET: u64 = 5;
    const SOCK_NONBLOCK: u64 = 0x0800;
    const SOL_SOCKET: u64 = 1;
    const SO_PASSCRED: u64 = 16;
    const SO_PEERCRED: u64 = 17;
    const EPERM: u64 = 1;
    const ENOPROTOOPT: u64 = 92;

    for abi in [Abi::X86_64, Abi::Aarch64] {
        // Start an unprivileged process (pid=77, uid=1000, gid=2000).
        let start = Start {
            credentials: Credentials::for_ids(1000, 2000, Vec::new()),
            ..Start::default()
        };
        let mut proc = Process::<MockResources>::with_descriptors(
            abi,
            NonZeroU32::new(77).unwrap(),
            0x10_0000,
            standard_streams::<MockResources>(),
            start,
        );
        let mut mem = Memory::new(8192);
        let mut plat = Platform {
            net: MockNet::default(),
            now: 0,
        };

        // Unbound AF_UNIX reports SO_PEERCRED = {0, -1, -1}.
        let unbound = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [AF_UNIX, SOCK_DGRAM, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        mem.write(64, &12u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Getsockopt,
                [unbound, SOL_SOCKET, SO_PEERCRED, 80, 64, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let mut uc = [0u8; 12];
        mem.read(80, &mut uc).unwrap();
        assert_eq!(i32::from_le_bytes(uc[0..4].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(uc[4..8].try_into().unwrap()), u32::MAX);
        assert_eq!(u32::from_le_bytes(uc[8..12].try_into().unwrap()), u32::MAX);

        // SO_PEERCRED is read-only (ENOPROTOOPT on setsockopt).
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Setsockopt,
                [unbound, SOL_SOCKET, SO_PEERCRED, 80, 12, 0],
                &mut mem,
                &mut plat,
            ),
            ENOPROTOOPT.wrapping_neg()
        );

        // Connected SOCK_SEQPACKET pair records creator's (77, 1000, 2000).
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Socketpair,
                [AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0, 100, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let mut sv = [0u8; 8];
        mem.read(100, &mut sv).unwrap();
        let s0 = i32::from_le_bytes(sv[0..4].try_into().unwrap()) as u64;
        let s1 = i32::from_le_bytes(sv[4..8].try_into().unwrap()) as u64;

        mem.write(64, &12u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Getsockopt,
                [s1, SOL_SOCKET, SO_PEERCRED, 80, 64, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        mem.read(80, &mut uc).unwrap();
        assert_eq!(i32::from_le_bytes(uc[0..4].try_into().unwrap()), 77);
        assert_eq!(u32::from_le_bytes(uc[4..8].try_into().unwrap()), 1000);
        assert_eq!(u32::from_le_bytes(uc[8..12].try_into().unwrap()), 2000);

        // Sending while SO_PASSCRED == 0 suppresses SCM_CREDENTIALS even if explicitly sent.
        let own_cred = encode_scm_creds_cmsg(77, 1000, 2000);
        mem.write(200, b"a").unwrap();
        mem.write(300, &own_cred).unwrap();
        write_msghdr(&mut mem, 400, 464, 200, 1, 300, 32);
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Sendmsg,
                [s0, 400, 0, 0, 0, 0],
                &mut mem,
                &mut plat
            ),
            1
        );
        write_msghdr(&mut mem, 500, 564, 600, 16, 700, 64);
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvmsg,
                [s1, 500, 0, 0, 0, 0],
                &mut mem,
                &mut plat
            ),
            1
        );
        let mut ctl_len = [0u8; 8];
        mem.read(540, &mut ctl_len).unwrap();
        assert_eq!(u64::from_le_bytes(ctl_len), 0);

        // Spoofing pid/uid/gid without capabilities fails with EPERM.
        for bad in [
            encode_scm_creds_cmsg(78, 1000, 2000),
            encode_scm_creds_cmsg(77, 0, 2000),
            encode_scm_creds_cmsg(77, 1000, 0),
        ] {
            mem.write(300, &bad).unwrap();
            write_msghdr(&mut mem, 400, 464, 200, 1, 300, 32);
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Sendmsg,
                    [s0, 400, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat
                ),
                EPERM.wrapping_neg()
            );
        }

        // Send a plain message BEFORE SO_PASSCRED is enabled -> receives overflow creds (0, 65534, 65534).
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Sendto,
                [s0, 200, 1, 0, 0, 0],
                &mut mem,
                &mut plat
            ),
            1
        );
        mem.write(120, &1i32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Setsockopt,
                [s1, SOL_SOCKET, SO_PASSCRED, 120, 4, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        mem.write(124, &4u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Getsockopt,
                [s1, SOL_SOCKET, SO_PASSCRED, 128, 124, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let mut pc_out = [0u8; 4];
        mem.read(128, &mut pc_out).unwrap();
        assert_eq!(i32::from_le_bytes(pc_out), 1);

        write_msghdr(&mut mem, 500, 564, 600, 16, 700, 64);
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvmsg,
                [s1, 500, 0, 0, 0, 0],
                &mut mem,
                &mut plat
            ),
            1
        );
        let mut rctl = [0u8; 32];
        mem.read(700, &mut rctl).unwrap();
        assert_eq!(u64::from_le_bytes(rctl[0..8].try_into().unwrap()), 28);
        assert_eq!(i32::from_le_bytes(rctl[8..12].try_into().unwrap()), 1);
        assert_eq!(i32::from_le_bytes(rctl[12..16].try_into().unwrap()), 2);
        assert_eq!(i32::from_le_bytes(rctl[16..20].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(rctl[20..24].try_into().unwrap()), 65_534);
        assert_eq!(u32::from_le_bytes(rctl[24..28].try_into().unwrap()), 65_534);

        // Sending AFTER SO_PASSCRED is enabled attaches implicit (77, 1000, 2000) AND
        // emits SCM_CREDENTIALS before SCM_RIGHTS when both are present.
        let rights = encode_scm_rights_cmsg(&[unbound as i32]);
        mem.write(300, &rights).unwrap();
        write_msghdr(&mut mem, 400, 464, 200, 1, 300, rights.len() as u64);
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Sendmsg,
                [s0, 400, 0, 0, 0, 0],
                &mut mem,
                &mut plat
            ),
            1
        );
        write_msghdr(&mut mem, 500, 564, 600, 16, 700, 128);
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvmsg,
                [s1, 500, 0, 0, 0, 0],
                &mut mem,
                &mut plat
            ),
            1
        );
        mem.read(540, &mut ctl_len).unwrap();
        assert_eq!(u64::from_le_bytes(ctl_len), 32 + 24);
        let mut both = [0u8; 56];
        mem.read(700, &mut both).unwrap();
        // First cmsg: SCM_CREDENTIALS (77, 1000, 2000).
        assert_eq!(i32::from_le_bytes(both[12..16].try_into().unwrap()), 2);
        assert_eq!(i32::from_le_bytes(both[16..20].try_into().unwrap()), 77);
        assert_eq!(u32::from_le_bytes(both[20..24].try_into().unwrap()), 1000);
        assert_eq!(u32::from_le_bytes(both[24..28].try_into().unwrap()), 2000);
        // Second cmsg: SCM_RIGHTS carrying the received fd.
        assert_eq!(i32::from_le_bytes(both[44..48].try_into().unwrap()), 1);
        let rx_fd = i32::from_le_bytes(both[48..52].try_into().unwrap());
        assert!(rx_fd >= 0);
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Close,
                [rx_fd as u64, 0, 0, 0, 0, 0],
                &mut mem,
                &mut plat
            ),
            0
        );

        // Root process (CAP_SYS_ADMIN | CAP_SETUID | CAP_SETGID) can send explicit credentials.
        let mut root_proc = new_process(abi);
        assert_eq!(
            call_op(
                &mut root_proc,
                abi,
                Operation::Socketpair,
                [AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, 100, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        mem.read(100, &mut sv).unwrap();
        let r0 = i32::from_le_bytes(sv[0..4].try_into().unwrap()) as u64;
        let r1 = i32::from_le_bytes(sv[4..8].try_into().unwrap()) as u64;
        mem.write(120, &1i32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut root_proc,
                abi,
                Operation::Setsockopt,
                [r1, SOL_SOCKET, SO_PASSCRED, 120, 4, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let spoof = encode_scm_creds_cmsg(555, 1234, 5678);
        mem.write(300, &spoof).unwrap();
        write_msghdr(&mut mem, 400, 464, 200, 1, 300, 32);
        assert_eq!(
            call_op(
                &mut root_proc,
                abi,
                Operation::Sendmsg,
                [r0, 400, 0, 0, 0, 0],
                &mut mem,
                &mut plat
            ),
            1
        );
        write_msghdr(&mut mem, 500, 564, 600, 16, 700, 64);
        assert_eq!(
            call_op(
                &mut root_proc,
                abi,
                Operation::Recvmsg,
                [r1, 500, 0, 0, 0, 0],
                &mut mem,
                &mut plat
            ),
            1
        );
        mem.read(700, &mut rctl).unwrap();
        assert_eq!(i32::from_le_bytes(rctl[16..20].try_into().unwrap()), 555);
        assert_eq!(u32::from_le_bytes(rctl[20..24].try_into().unwrap()), 1234);
        assert_eq!(u32::from_le_bytes(rctl[24..28].try_into().unwrap()), 5678);
    }
}

fn write_sockaddr_un_path(mem: &mut Memory, addr: u64, path: &[u8]) -> u64 {
    let mut raw = [0u8; 110];
    raw[0..2].copy_from_slice(&1u16.to_le_bytes()); // AF_UNIX
    raw[2..2 + path.len()].copy_from_slice(path);
    let len = 2 + path.len() + 1;
    mem.write(addr, &raw[..len]).unwrap();
    len as u64
}

fn write_sockaddr_un_abstract(mem: &mut Memory, addr: u64, name: &[u8]) -> u64 {
    let mut raw = [0u8; 110];
    raw[0..2].copy_from_slice(&1u16.to_le_bytes()); // AF_UNIX
    raw[2] = 0;
    raw[3..3 + name.len()].copy_from_slice(name);
    let len = 3 + name.len();
    mem.write(addr, &raw[..len]).unwrap();
    len as u64
}

#[test]
fn unix_named_stream_lifecycle_accept4_peercred_scm_rights_poll_and_stale() {
    const AF_UNIX: u64 = 1;
    const SOCK_STREAM: u64 = 1;
    const SOCK_NONBLOCK: u64 = 0o4000;
    const SOCK_CLOEXEC: u64 = 0o200_0000;
    const SOL_SOCKET: u64 = 1;
    const SO_TYPE: u64 = 3;
    const SO_PASSCRED: u64 = 16;
    const SO_PEERCRED: u64 = 17;
    const SO_ACCEPTCONN: u64 = 30;
    const SO_DOMAIN: u64 = 39;
    const F_GETFD: u64 = 1;
    const F_GETFL: u64 = 3;
    const FD_CLOEXEC: u64 = 1;
    const O_NONBLOCK: u64 = 0o4000;
    const SHUT_WR: u64 = 1;
    const EINVAL: u64 = 22;
    const EADDRINUSE: u64 = 98;
    const ECONNREFUSED: u64 = 111;
    const EPOLL_CTL_ADD: u64 = 1;
    const EPOLLIN: u32 = 0x001;
    const POLLIN: i16 = 0x001;
    const POLLHUP: i16 = 0x010;
    const POLLRDHUP: i16 = 0x2000;

    for abi in [Abi::X86_64, Abi::Aarch64] {
        let mut srv_creds = helios_linux::syscall::Credentials::root();
        srv_creds.user.real = 1000;
        srv_creds.user.effective = 1000;
        srv_creds.group.real = 1000;
        srv_creds.group.effective = 1000;
        let mut srv_proc = Process::with_descriptors(
            abi,
            NonZeroU32::new(10).unwrap(),
            0x10_0000,
            helios_linux::syscall::standard_streams::<MockResources>(),
            helios_linux::syscall::Start {
                credentials: srv_creds,
                ..Default::default()
            },
        );
        let mut cli_creds = helios_linux::syscall::Credentials::root();
        cli_creds.user.real = 2000;
        cli_creds.user.effective = 2000;
        cli_creds.group.real = 2000;
        cli_creds.group.effective = 2000;
        let mut cli_proc = Process::with_descriptors(
            abi,
            NonZeroU32::new(20).unwrap(),
            0x10_0000,
            helios_linux::syscall::standard_streams::<MockResources>(),
            helios_linux::syscall::Start {
                credentials: cli_creds,
                ..Default::default()
            },
        );

        let mut mem = Memory::new(8192);
        let mut plat = Platform {
            net: MockNet::default(),
            now: 0,
        };

        let srv_fd = call_op(
            &mut srv_proc,
            abi,
            Operation::Socket,
            [AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        assert!(srv_fd < 16);

        // Listen before bind -> EINVAL.
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Listen,
                [srv_fd, 4, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            EINVAL.wrapping_neg()
        );

        // Bind to pathname.
        let path_len = write_sockaddr_un_path(&mut mem, 100, b"/tmp/chrome-singleton.sock");
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Bind,
                [srv_fd, 100, path_len, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );

        // Double bind on same socket -> EINVAL.
        let other_len = write_sockaddr_un_path(&mut mem, 240, b"/tmp/other.sock");
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Bind,
                [srv_fd, 240, other_len, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            EINVAL.wrapping_neg()
        );

        // Duplicate bind on same pathname -> EADDRINUSE.
        let dup_fd = call_op(
            &mut srv_proc,
            abi,
            Operation::Socket,
            [AF_UNIX, SOCK_STREAM, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Bind,
                [dup_fd, 100, path_len, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            EADDRINUSE.wrapping_neg()
        );
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Close,
                [dup_fd, 0, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );

        // SO_ACCEPTCONN is 0 before listen, 1 after listen; SO_TYPE/SO_DOMAIN/fstat S_IFSOCK.
        mem.write(400, &4u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Getsockopt,
                [srv_fd, SOL_SOCKET, SO_ACCEPTCONN, 404, 400, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let mut opt = [0u8; 4];
        mem.read(404, &mut opt).unwrap();
        assert_eq!(i32::from_le_bytes(opt), 0);

        // Enable SO_PASSCRED before listen so accepted sockets inherit it.
        mem.write(412, &1i32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Setsockopt,
                [srv_fd, SOL_SOCKET, SO_PASSCRED, 412, 4, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );

        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Listen,
                [srv_fd, 2, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        // Re-calling listen updates backlog.
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Listen,
                [srv_fd, 8, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        for (optname, expected) in [
            (SO_ACCEPTCONN, 1i32),
            (SO_TYPE, SOCK_STREAM as i32),
            (SO_DOMAIN, AF_UNIX as i32),
        ] {
            mem.write(400, &4u32.to_le_bytes()).unwrap();
            assert_eq!(
                call_op(
                    &mut srv_proc,
                    abi,
                    Operation::Getsockopt,
                    [srv_fd, SOL_SOCKET, optname, 404, 400, 0],
                    &mut mem,
                    &mut plat,
                ),
                0
            );
            mem.read(404, &mut opt).unwrap();
            assert_eq!(i32::from_le_bytes(opt), expected);
        }

        // fstat reports S_IFSOCK (0o140000).
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Fstat,
                [srv_fd, 4200, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let mode_off = match abi {
            Abi::X86_64 => 24,
            Abi::Aarch64 => 16,
        };
        let mut mode_bytes = [0u8; 4];
        mem.read(4200 + mode_off, &mut mode_bytes).unwrap();
        assert_eq!(u32::from_le_bytes(mode_bytes) & 0o170000, 0o140000);

        // Nonblocking accept on empty queue -> EAGAIN.
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Accept4,
                [srv_fd, 0, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            EAGAIN.wrapping_neg()
        );

        // epoll on empty listener sees 0 events.
        let epfd = call_op(
            &mut srv_proc,
            abi,
            Operation::EpollCreate1,
            [0, 0, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        let mut ev = [0u8; 16];
        ev[0..4].copy_from_slice(&EPOLLIN.to_le_bytes());
        let data_off = match abi {
            Abi::X86_64 => 4,
            Abi::Aarch64 => 8,
        };
        ev[data_off..data_off + 8].copy_from_slice(&0xCAFEu64.to_le_bytes());
        mem.write(4500, &ev).unwrap();
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::EpollCtl,
                [epfd, EPOLL_CTL_ADD, srv_fd, 4500, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::EpollPwait,
                [epfd, 4600, 4, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );

        // Client binds abstract address, enables SO_PASSCRED, connects to pathname.
        let cli_fd = call_op(
            &mut cli_proc,
            abi,
            Operation::Socket,
            [AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        let cli_abs_len = write_sockaddr_un_abstract(&mut mem, 500, b"client-id");
        assert_eq!(
            call_op(
                &mut cli_proc,
                abi,
                Operation::Bind,
                [cli_fd, 500, cli_abs_len, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            call_op(
                &mut cli_proc,
                abi,
                Operation::Connect,
                [cli_fd, 100, path_len, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );

        // Listener now reports EPOLLIN!
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::EpollPwait,
                [epfd, 4600, 4, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            1
        );

        // Server accepts with SOCK_NONBLOCK | SOCK_CLOEXEC and reads client's abstract addr.
        mem.write(700, &110u32.to_le_bytes()).unwrap();
        let acc_fd = call_op(
            &mut srv_proc,
            abi,
            Operation::Accept4,
            [srv_fd, 704, 700, SOCK_NONBLOCK | SOCK_CLOEXEC, 0, 0],
            &mut mem,
            &mut plat,
        );
        assert!(acc_fd < 32);
        let mut out_len = [0u8; 4];
        mem.read(700, &mut out_len).unwrap();
        assert_eq!(u32::from_le_bytes(out_len) as u64, cli_abs_len);
        let mut peer_sa = [0u8; 16];
        mem.read(704, &mut peer_sa[..cli_abs_len as usize]).unwrap();
        assert_eq!(u16::from_le_bytes([peer_sa[0], peer_sa[1]]), 1);
        assert_eq!(peer_sa[2], 0);
        assert_eq!(&peer_sa[3..cli_abs_len as usize], b"client-id");

        // Verify SOCK_CLOEXEC and SOCK_NONBLOCK on accepted fd.
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Fcntl,
                [acc_fd, F_GETFD, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            FD_CLOEXEC
        );
        assert_ne!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Fcntl,
                [acc_fd, F_GETFL, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ) & O_NONBLOCK,
            0
        );

        // Verify getsockname / getpeername on accepted socket and client socket.
        mem.write(900, &110u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Getsockname,
                [acc_fd, 904, 900, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        mem.read(900, &mut out_len).unwrap();
        assert_eq!(u32::from_le_bytes(out_len) as u64, path_len);
        let mut got_path = vec![0u8; path_len as usize];
        mem.read(904, &mut got_path).unwrap();
        assert_eq!(
            &got_path[2..path_len as usize - 1],
            b"/tmp/chrome-singleton.sock"
        );
        assert_eq!(got_path[path_len as usize - 1], 0);

        mem.write(900, &110u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut cli_proc,
                abi,
                Operation::Getpeername,
                [cli_fd, 904, 900, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        mem.read(900, &mut out_len).unwrap();
        assert_eq!(u32::from_le_bytes(out_len) as u64, path_len);

        // Verify SO_PEERCRED on both sides!
        mem.write(400, &12u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Getsockopt,
                [acc_fd, SOL_SOCKET, SO_PEERCRED, 1100, 400, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let mut cred = [0u8; 12];
        mem.read(1100, &mut cred).unwrap();
        assert_eq!(i32::from_le_bytes(cred[0..4].try_into().unwrap()), 20);
        assert_eq!(u32::from_le_bytes(cred[4..8].try_into().unwrap()), 2000);
        assert_eq!(u32::from_le_bytes(cred[8..12].try_into().unwrap()), 2000);

        mem.write(400, &12u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut cli_proc,
                abi,
                Operation::Getsockopt,
                [cli_fd, SOL_SOCKET, SO_PEERCRED, 1100, 400, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        mem.read(1100, &mut cred).unwrap();
        assert_eq!(i32::from_le_bytes(cred[0..4].try_into().unwrap()), 10);
        assert_eq!(u32::from_le_bytes(cred[4..8].try_into().unwrap()), 1000);
        assert_eq!(u32::from_le_bytes(cred[8..12].try_into().unwrap()), 1000);

        // Client sends SCM_RIGHTS + payload; accepted socket receives SCM_CREDENTIALS + SCM_RIGHTS.
        let extra_sock = call_op(
            &mut cli_proc,
            abi,
            Operation::Socket,
            [AF_UNIX, SOCK_STREAM, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        mem.write(1200, b"hi!").unwrap();
        let cmsg = encode_scm_rights_cmsg(&[extra_sock as i32]);
        mem.write(1300, &cmsg).unwrap();
        write_msghdr(&mut mem, 1400, 1464, 1200, 3, 1300, cmsg.len() as u64);
        assert_eq!(
            call_op(
                &mut cli_proc,
                abi,
                Operation::Sendmsg,
                [cli_fd, 1400, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            3
        );
        write_msghdr(&mut mem, 1500, 1564, 1600, 16, 1700, 128);
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Recvmsg,
                [acc_fd, 1500, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            3
        );
        let mut rx_data = [0u8; 3];
        mem.read(1600, &mut rx_data).unwrap();
        assert_eq!(&rx_data, b"hi!");
        let mut rx_cmsg = [0u8; 56];
        mem.read(1700, &mut rx_cmsg).unwrap();
        assert_eq!(i32::from_le_bytes(rx_cmsg[12..16].try_into().unwrap()), 2); // SCM_CREDENTIALS
        assert_eq!(i32::from_le_bytes(rx_cmsg[16..20].try_into().unwrap()), 20);
        assert_eq!(i32::from_le_bytes(rx_cmsg[44..48].try_into().unwrap()), 1); // SCM_RIGHTS
        let rx_fd = i32::from_le_bytes(rx_cmsg[48..52].try_into().unwrap()) as u64;
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Close,
                [rx_fd, 0, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );

        // Unbound client connecting gives 2-byte AF_UNIX peer address in accept().
        let unbound_cli = call_op(
            &mut cli_proc,
            abi,
            Operation::Socket,
            [AF_UNIX, SOCK_STREAM, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        assert_eq!(
            call_op(
                &mut cli_proc,
                abi,
                Operation::Connect,
                [unbound_cli, 100, path_len, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        mem.write(700, &110u32.to_le_bytes()).unwrap();
        let acc2 = call_op(
            &mut srv_proc,
            abi,
            Operation::Accept,
            [srv_fd, 704, 700, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        mem.read(700, &mut out_len).unwrap();
        assert_eq!(u32::from_le_bytes(out_len), 2);
        let mut fam = [0u8; 2];
        mem.read(704, &mut fam).unwrap();
        assert_eq!(u16::from_le_bytes(fam), 1);

        // shutdown(SHUT_WR) on client delivers EOF + POLLRDHUP to server.
        assert_eq!(
            call_op(
                &mut cli_proc,
                abi,
                Operation::Shutdown,
                [cli_fd, SHUT_WR, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let mut pfd = [0u8; 8];
        pfd[0..4].copy_from_slice(&(acc_fd as i32).to_le_bytes());
        pfd[4..6].copy_from_slice(&(POLLIN | POLLRDHUP).to_le_bytes());
        mem.write(2000, &pfd).unwrap();
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Ppoll,
                [2000, 1, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            1
        );
        let mut rev = [0u8; 2];
        mem.read(2006, &mut rev).unwrap();
        assert_ne!(i16::from_le_bytes(rev) & POLLRDHUP, 0);
        // Full close delivers POLLHUP as well.
        assert_eq!(
            call_op(
                &mut cli_proc,
                abi,
                Operation::Close,
                [cli_fd, 0, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        mem.write(2000, &pfd).unwrap();
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Ppoll,
                [2000, 1, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            1
        );
        mem.read(2006, &mut rev).unwrap();
        assert_ne!(i16::from_le_bytes(rev) & POLLHUP, 0);

        // Dup listener, close original -> dup still keeps listener alive; close dup -> stale socket -> ECONNREFUSED!
        let dup_srv = call_op(
            &mut srv_proc,
            abi,
            Operation::Dup,
            [srv_fd, 0, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Close,
                [srv_fd, 0, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let cli_while_dup = call_op(
            &mut cli_proc,
            abi,
            Operation::Socket,
            [AF_UNIX, SOCK_STREAM, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        assert_eq!(
            call_op(
                &mut cli_proc,
                abi,
                Operation::Connect,
                [cli_while_dup, 100, path_len, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Close,
                [dup_srv, 0, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let stale_cli = call_op(
            &mut cli_proc,
            abi,
            Operation::Socket,
            [AF_UNIX, SOCK_STREAM, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        assert_eq!(
            call_op(
                &mut cli_proc,
                abi,
                Operation::Connect,
                [stale_cli, 100, path_len, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            ECONNREFUSED.wrapping_neg()
        );

        // Non-socket regular file in VFS -> ECONNREFUSED.
        plat.net
            .unix_vfs
            .lock()
            .insert(String::from("/tmp/regular"), (999, false));
        let reg_len = write_sockaddr_un_path(&mut mem, 2200, b"/tmp/regular");
        assert_eq!(
            call_op(
                &mut cli_proc,
                abi,
                Operation::Connect,
                [stale_cli, 2200, reg_len, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            ECONNREFUSED.wrapping_neg()
        );

        // Unlinking stale pathname allows a new listener to bind the same path.
        plat.net
            .unix_vfs
            .lock()
            .remove("/tmp/chrome-singleton.sock");
        let srv2 = call_op(
            &mut srv_proc,
            abi,
            Operation::Socket,
            [AF_UNIX, SOCK_STREAM, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Bind,
                [srv2, 100, path_len, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            call_op(
                &mut srv_proc,
                abi,
                Operation::Close,
                [acc2, 0, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
    }
}

#[test]
fn unix_named_seqpacket_and_prototype_mismatch() {
    const AF_UNIX: u64 = 1;
    const SOCK_STREAM: u64 = 1;
    const SOCK_DGRAM: u64 = 2;
    const SOCK_SEQPACKET: u64 = 5;
    const SOCK_NONBLOCK: u64 = 0o4000;
    const MSG_PEEK: u64 = 0x02;
    const MSG_TRUNC: u64 = 0x20;
    const EPROTOTYPE: u64 = 91;

    for abi in [Abi::X86_64, Abi::Aarch64] {
        let mut proc = new_process(abi);
        let mut mem = Memory::new(4096);
        let mut plat = Platform {
            net: MockNet::default(),
            now: 0,
        };

        let srv = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        let path_len = write_sockaddr_un_path(&mut mem, 100, b"/tmp/seq.sock");
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Bind,
                [srv, 100, path_len, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Listen,
                [srv, 4, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );

        // Wrong types -> EPROTOTYPE.
        for wrong_kind in [SOCK_STREAM, SOCK_DGRAM] {
            let bad = call_op(
                &mut proc,
                abi,
                Operation::Socket,
                [AF_UNIX, wrong_kind, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            );
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Connect,
                    [bad, 100, path_len, 0, 0, 0],
                    &mut mem,
                    &mut plat,
                ),
                EPROTOTYPE.wrapping_neg()
            );
        }

        let cli = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Connect,
                [cli, 100, path_len, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let acc = call_op(
            &mut proc,
            abi,
            Operation::Accept4,
            [srv, 0, 0, SOCK_NONBLOCK, 0, 0],
            &mut mem,
            &mut plat,
        );

        mem.write(300, b"packet1").unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Sendto,
                [cli, 300, 7, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            7
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Sendto,
                [cli, 300, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );

        // Peek + MSG_TRUNC reports full length 7 while reading 3 bytes.
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvfrom,
                [acc, 400, 3, MSG_PEEK | MSG_TRUNC, 0, 0],
                &mut mem,
                &mut plat,
            ),
            7
        );
        let mut buf = [0u8; 7];
        mem.read(400, &mut buf[..3]).unwrap();
        assert_eq!(&buf[..3], b"pac");

        // Consuming read receives full first packet, then zero-length second packet.
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvfrom,
                [acc, 400, 16, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            7
        );
        mem.read(400, &mut buf).unwrap();
        assert_eq!(&buf, b"packet1");
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvfrom,
                [acc, 400, 16, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
    }
}

#[test]
fn unix_named_dgram_sendto_recvfrom_connect_and_ancillary() {
    const AF_UNSPEC: u16 = 0;
    const AF_UNIX: u64 = 1;
    const SOCK_DGRAM: u64 = 2;
    const SOCK_NONBLOCK: u64 = 0o4000;
    const SOL_SOCKET: u64 = 1;
    const SO_PASSCRED: u64 = 16;
    const EOPNOTSUPP: u64 = 95;
    const EISCONN: u64 = 106;

    for abi in [Abi::X86_64, Abi::Aarch64] {
        let mut proc = new_process(abi);
        let mut mem = Memory::new(8192);
        let mut plat = Platform {
            net: MockNet::default(),
            now: 0,
        };

        let srv = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        let srv_len = write_sockaddr_un_path(&mut mem, 100, b"/tmp/dgram.sock");
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Bind,
                [srv, 100, srv_len, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Listen,
                [srv, 4, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            EOPNOTSUPP.wrapping_neg()
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Accept,
                [srv, 0, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            EOPNOTSUPP.wrapping_neg()
        );
        mem.write(180, &1i32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Setsockopt,
                [srv, SOL_SOCKET, SO_PASSCRED, 180, 4, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );

        // Bound sender sends payload + SCM_RIGHTS via sendmsg with msg_name.
        let cli = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        let cli_len = write_sockaddr_un_path(&mut mem, 240, b"/tmp/cli.sock");
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Bind,
                [cli, 240, cli_len, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let passed_sock = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [AF_UNIX, SOCK_DGRAM, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        mem.write(400, b"dgram!").unwrap();
        let rights = encode_scm_rights_cmsg(&[passed_sock as i32]);
        mem.write(420, &rights).unwrap();
        write_msghdr(&mut mem, 500, 564, 400, 6, 420, rights.len() as u64);
        // Set msg_name = 100 (srv addr), msg_namelen = srv_len.
        mem.write(500, &100u64.to_le_bytes()).unwrap();
        mem.write(508, &(srv_len as u32).to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Sendmsg,
                [cli, 500, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            6
        );

        // recvmsg populates msg_name with cli's bound pathname + SCM_CREDENTIALS + SCM_RIGHTS.
        write_msghdr(&mut mem, 700, 764, 800, 16, 900, 128);
        mem.write(700, &1100u64.to_le_bytes()).unwrap();
        mem.write(708, &110u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvmsg,
                [srv, 700, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            6
        );
        let mut rx = [0u8; 6];
        mem.read(800, &mut rx).unwrap();
        assert_eq!(&rx, b"dgram!");
        let mut namelen = [0u8; 4];
        mem.read(708, &mut namelen).unwrap();
        assert_eq!(u32::from_le_bytes(namelen) as u64, cli_len);
        let mut sender_sa = vec![0u8; cli_len as usize];
        mem.read(1100, &mut sender_sa).unwrap();
        assert_eq!(&sender_sa[2..cli_len as usize - 1], b"/tmp/cli.sock");
        let mut rctl = [0u8; 56];
        mem.read(900, &mut rctl).unwrap();
        assert_eq!(i32::from_le_bytes(rctl[12..16].try_into().unwrap()), 2); // SCM_CREDENTIALS
        assert_eq!(i32::from_le_bytes(rctl[44..48].try_into().unwrap()), 1); // SCM_RIGHTS

        // Unbound sender sets recvfrom *addrlen = 0.
        let unbound = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        mem.write(400, b"anon").unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Sendto,
                [unbound, 400, 4, 0, 100, srv_len],
                &mut mem,
                &mut plat,
            ),
            4
        );
        mem.write(1300, &110u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvfrom,
                [srv, 800, 16, 0, 1304, 1300],
                &mut mem,
                &mut plat,
            ),
            4
        );
        mem.read(1300, &mut namelen).unwrap();
        assert_eq!(u32::from_le_bytes(namelen), 0);

        // connect() sets default peer, rejects explicit dest with EISCONN, AF_UNSPEC dissolves.
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Connect,
                [unbound, 100, srv_len, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Sendto,
                [unbound, 400, 4, 0, 100, srv_len],
                &mut mem,
                &mut plat,
            ),
            EISCONN.wrapping_neg()
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Sendto,
                [unbound, 400, 4, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            4
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvfrom,
                [srv, 800, 16, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            4
        );
        mem.write(1500, &AF_UNSPEC.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Connect,
                [unbound, 1500, 2, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Sendto,
                [unbound, 400, 4, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            ENOTCONN.wrapping_neg()
        );
    }
}

#[test]
fn unix_abstract_namespace_and_autobind() {
    const AF_UNIX: u64 = 1;
    const SOCK_STREAM: u64 = 1;
    const SOCK_NONBLOCK: u64 = 0o4000;
    const EINVAL: u64 = 22;
    const EADDRINUSE: u64 = 98;
    const ECONNREFUSED: u64 = 111;

    for abi in [Abi::X86_64, Abi::Aarch64] {
        let mut proc = new_process(abi);
        let mut mem = Memory::new(4096);
        let mut plat = Platform {
            net: MockNet::default(),
            now: 0,
        };

        // Abstract name with embedded NUL byte.
        let srv = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        let abs_len = write_sockaddr_un_abstract(&mut mem, 100, b"foo\0bar");
        assert_eq!(abs_len, 10);
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Bind,
                [srv, 100, abs_len, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        // Duplicate bind -> EADDRINUSE.
        let dup = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [AF_UNIX, SOCK_STREAM, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Bind,
                [dup, 100, abs_len, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            EADDRINUSE.wrapping_neg()
        );
        // getsockname returns exact 10 bytes (no trailing NUL).
        mem.write(300, &110u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Getsockname,
                [srv, 304, 300, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let mut len_out = [0u8; 4];
        mem.read(300, &mut len_out).unwrap();
        assert_eq!(u32::from_le_bytes(len_out), 10);
        let mut got_sa = [0u8; 10];
        mem.read(304, &mut got_sa).unwrap();
        assert_eq!(&got_sa[2..10], b"\0foo\0bar");

        // Closing frees abstract name immediately -> re-bind succeeds.
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Close,
                [srv, 0, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Connect,
                [dup, 100, abs_len, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            ECONNREFUSED.wrapping_neg()
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Bind,
                [dup, 100, abs_len, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );

        // Autobind (addrlen == 2): allocates 5-hex-digit \0xxxxx abstract address.
        let auto = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        mem.write(500, &1u16.to_le_bytes()).unwrap(); // AF_UNIX, addrlen = 2
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Bind,
                [auto, 500, 2, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        // Double autobind -> EINVAL.
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Bind,
                [auto, 500, 2, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            EINVAL.wrapping_neg()
        );
        mem.write(600, &110u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Getsockname,
                [auto, 604, 600, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        mem.read(600, &mut len_out).unwrap();
        assert_eq!(u32::from_le_bytes(len_out), 8); // 2 (family) + 1 (\0) + 5 hex digits
        let mut auto_sa = [0u8; 8];
        mem.read(604, &mut auto_sa).unwrap();
        assert_eq!(auto_sa[2], 0);
        assert!(auto_sa[3..8].iter().all(u8::is_ascii_hexdigit));

        // Listen & connect to the autobound abstract name.
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Listen,
                [auto, 2, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let cli = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Connect,
                [cli, 604, 8, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let acc = call_op(
            &mut proc,
            abi,
            Operation::Accept4,
            [auto, 0, 0, SOCK_NONBLOCK, 0, 0],
            &mut mem,
            &mut plat,
        );
        assert!(acc < 32);
    }
}

#[test]
fn udp_quic_sockopts_pktinfo_and_msg_errqueue_round_trip_on_both_abis() {
    use helios_linux::syscall::{
        ECONNREFUSED, EMSGSIZE, ENODEV, ENOPROTOOPT, ENOTCONN, UdpPktInfo, UdpRecvError,
        UdpRecvPacket,
    };

    const AF_INET: u64 = 2;
    const AF_INET6: u64 = 10;
    const SOCK_DGRAM: u64 = 2;
    const IPPROTO_IP: u64 = 0;
    const IPPROTO_IPV6: u64 = 41;
    const IP_PKTINFO: u64 = 8;
    const IP_MTU_DISCOVER: u64 = 10;
    const IP_RECVERR: u64 = 11;
    const IP_MTU: u64 = 14;
    const IPV6_MTU_DISCOVER: u64 = 23;
    const IPV6_MTU: u64 = 24;
    const IPV6_RECVERR: u64 = 25;
    const IPV6_RECVPKTINFO: u64 = 49;
    const IPV6_PKTINFO: u64 = 50;
    const MSG_CTRUNC: u32 = 0x08;
    const MSG_ERRQUEUE: u64 = 0x2000;
    const POLLIN: i16 = 0x001;
    const POLLERR: i16 = 0x008;
    const EINVAL: u64 = 22;

    fn encode_cmsg(level: i32, ty: i32, data: &[u8]) -> Vec<u8> {
        let cmsg_len = 16 + data.len();
        let aligned = (cmsg_len + 7) & !7;
        let mut out = vec![0u8; aligned];
        out[0..8].copy_from_slice(&(cmsg_len as u64).to_le_bytes());
        out[8..12].copy_from_slice(&level.to_le_bytes());
        out[12..16].copy_from_slice(&ty.to_le_bytes());
        out[16..cmsg_len].copy_from_slice(data);
        out
    }

    fn write_sockaddr_in(mem: &mut Memory, ptr: u64, ip: [u8; 4], port: u16) {
        let mut sa = [0u8; 16];
        sa[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
        sa[2..4].copy_from_slice(&port.to_be_bytes());
        sa[4..8].copy_from_slice(&ip);
        mem.write(ptr, &sa).unwrap();
    }

    fn write_sockaddr_in6(mem: &mut Memory, ptr: u64, ip: [u8; 16], port: u16) {
        let mut sa = [0u8; 28];
        sa[0..2].copy_from_slice(&(AF_INET6 as u16).to_le_bytes());
        sa[2..4].copy_from_slice(&port.to_be_bytes());
        sa[8..24].copy_from_slice(&ip);
        mem.write(ptr, &sa).unwrap();
    }

    for abi in [Abi::X86_64, Abi::Aarch64] {
        let mut proc = new_process(abi);
        let mut mem = Memory::new(8192);
        let mut plat = Platform {
            net: MockNet {
                allow_udp: true,
                ..Default::default()
            },
            now: 0,
        };

        let s4 = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [AF_INET, SOCK_DGRAM, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );
        let s6 = call_op(
            &mut proc,
            abi,
            Operation::Socket,
            [AF_INET6, SOCK_DGRAM, 0, 0, 0, 0],
            &mut mem,
            &mut plat,
        );

        // 1. Sockopt validation & round-tripping for IPv4 & IPv6.
        // IPv6 options on AF_INET fail with ENOPROTOOPT.
        mem.write(64, &4u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Getsockopt,
                [s4, IPPROTO_IPV6, IPV6_RECVPKTINFO, 80, 64, 0],
                &mut mem,
                &mut plat,
            ),
            ENOPROTOOPT.wrapping_neg()
        );
        // Default IP_MTU_DISCOVER == IP_PMTUDISC_WANT (1).
        mem.write(64, &4u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Getsockopt,
                [s4, IPPROTO_IP, IP_MTU_DISCOVER, 80, 64, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let mut val4 = [0u8; 4];
        mem.read(80, &mut val4).unwrap();
        assert_eq!(i32::from_le_bytes(val4), 1);

        // Invalid IP_MTU_DISCOVER (-1, 6) -> EINVAL; valid (2, 3, 5) -> 0.
        for bad in [-1i32, 6i32] {
            mem.write(80, &bad.to_le_bytes()).unwrap();
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Setsockopt,
                    [s4, IPPROTO_IP, IP_MTU_DISCOVER, 80, 4, 0],
                    &mut mem,
                    &mut plat,
                ),
                EINVAL.wrapping_neg()
            );
        }
        mem.write(80, &3i32.to_le_bytes()).unwrap(); // IP_PMTUDISC_PROBE
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Setsockopt,
                [s4, IPPROTO_IP, IP_MTU_DISCOVER, 80, 4, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        mem.write(64, &4u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Getsockopt,
                [s4, IPPROTO_IP, IP_MTU_DISCOVER, 80, 64, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        mem.read(80, &mut val4).unwrap();
        assert_eq!(i32::from_le_bytes(val4), 3);

        // IP_MTU / IPV6_MTU: read-only, ENOTCONN before connect, returns MTU after connect.
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Setsockopt,
                [s4, IPPROTO_IP, IP_MTU, 80, 4, 0],
                &mut mem,
                &mut plat,
            ),
            ENOPROTOOPT.wrapping_neg()
        );
        mem.write(64, &4u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Getsockopt,
                [s4, IPPROTO_IP, IP_MTU, 80, 64, 0],
                &mut mem,
                &mut plat,
            ),
            ENOTCONN.wrapping_neg()
        );
        mem.write(80, &2i32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Setsockopt,
                [s6, IPPROTO_IPV6, IPV6_MTU_DISCOVER, 80, 4, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        mem.write(64, &4u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Getsockopt,
                [s6, IPPROTO_IPV6, IPV6_MTU_DISCOVER, 80, 64, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        mem.read(80, &mut val4).unwrap();
        assert_eq!(i32::from_le_bytes(val4), 2);
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Setsockopt,
                [s6, IPPROTO_IPV6, IPV6_MTU, 80, 4, 0],
                &mut mem,
                &mut plat,
            ),
            ENOPROTOOPT.wrapping_neg()
        );
        mem.write(64, &4u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Getsockopt,
                [s6, IPPROTO_IPV6, IPV6_MTU, 80, 64, 0],
                &mut mem,
                &mut plat,
            ),
            ENOTCONN.wrapping_neg()
        );

        // Enable IP_PKTINFO + IP_RECVERR on s4, IPV6_RECVPKTINFO + IPV6_RECVERR on s6.
        mem.write(80, &1i32.to_le_bytes()).unwrap();
        for (fd, lvl, opt) in [
            (s4, IPPROTO_IP, IP_PKTINFO),
            (s4, IPPROTO_IP, IP_RECVERR),
            (s6, IPPROTO_IPV6, IPV6_RECVPKTINFO),
            (s6, IPPROTO_IPV6, IPV6_RECVERR),
        ] {
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Setsockopt,
                    [fd, lvl, opt, 80, 4, 0],
                    &mut mem,
                    &mut plat,
                ),
                0
            );
        }

        // Sticky IPV6_PKTINFO (setsockopt / getsockopt).
        let mut sticky_in6 = [0u8; 20];
        sticky_in6[0..16].copy_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
        sticky_in6[16..20].copy_from_slice(&2i32.to_le_bytes());
        mem.write(90, &sticky_in6).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Setsockopt,
                [s6, IPPROTO_IPV6, IPV6_PKTINFO, 90, 20, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        mem.write(64, &20u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Getsockopt,
                [s6, IPPROTO_IPV6, IPV6_PKTINFO, 120, 64, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let mut got_sticky = [0u8; 20];
        mem.read(120, &mut got_sticky).unwrap();
        assert_eq!(got_sticky, sticky_in6);

        // Bind and connect s4 so PMTU, IP_MTU, and sendmsg/recvmsg run on a live bound socket.
        write_sockaddr_in(&mut mem, 160, [10, 0, 2, 15], 40000);
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Bind,
                [s4, 160, 16, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            *plat.net.udp_pmtu_mode.lock(),
            Some(helios_unix::PmtuDiscoverMode::Probe)
        );
        assert_eq!(*plat.net.udp_recverr_flags.lock(), (true, false));

        write_sockaddr_in(&mut mem, 180, [198, 51, 100, 1], 443);
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Connect,
                [s4, 180, 16, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        *plat.net.udp_connected_mtu.lock() = Some(1280);
        mem.write(64, &4u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Getsockopt,
                [s4, IPPROTO_IP, IP_MTU, 80, 64, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        mem.read(80, &mut val4).unwrap();
        assert_eq!(i32::from_le_bytes(val4), 1280);

        // 2. sendmsg with IP_PKTINFO cmsg (valid + invalid length / ifindex).
        mem.write(200, b"hello").unwrap();
        let mut pktinfo_in = [0u8; 12];
        pktinfo_in[0..4].copy_from_slice(&2i32.to_le_bytes()); // ifindex = eth0
        pktinfo_in[4..8].copy_from_slice(&[10, 0, 2, 15]); // ipi_spec_dst
        let cmsg4 = encode_cmsg(IPPROTO_IP as i32, IP_PKTINFO as i32, &pktinfo_in);
        mem.write(300, &cmsg4).unwrap();
        write_msghdr(&mut mem, 400, 464, 200, 5, 300, cmsg4.len() as u64);
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Sendmsg,
                [s4, 400, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            5
        );
        assert_eq!(
            *plat.net.udp_last_send_info.lock(),
            Some(helios_linux::syscall::UdpSendInfo {
                source: Some(IpAddr::V4([10, 0, 2, 15])),
                ifindex: Some(2),
            })
        );

        // Invalid IP_PKTINFO length -> EINVAL; unknown ifindex (99) -> ENODEV.
        let bad_len_cmsg = encode_cmsg(IPPROTO_IP as i32, IP_PKTINFO as i32, &[0u8; 8]);
        mem.write(300, &bad_len_cmsg).unwrap();
        write_msghdr(&mut mem, 400, 464, 200, 5, 300, bad_len_cmsg.len() as u64);
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Sendmsg,
                [s4, 400, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            EINVAL.wrapping_neg()
        );
        let mut bad_if = [0u8; 12];
        bad_if[0..4].copy_from_slice(&99i32.to_le_bytes());
        let bad_if_cmsg = encode_cmsg(IPPROTO_IP as i32, IP_PKTINFO as i32, &bad_if);
        mem.write(300, &bad_if_cmsg).unwrap();
        write_msghdr(&mut mem, 400, 464, 200, 5, 300, bad_if_cmsg.len() as u64);
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Sendmsg,
                [s4, 400, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            ENODEV.wrapping_neg()
        );

        // 3. recvmsg receives IP_PKTINFO cmsg on s4 and IPV6_PKTINFO cmsg on s6.
        plat.net.udp_pktinfo_queue.lock().push(UdpRecvPacket {
            data: Bytes::from_static(b"pkt4"),
            peer: SocketAddr {
                ip: IpAddr::V4([198, 51, 100, 1]),
                port: 443,
            },
            original_len: 4,
            pktinfo: Some(UdpPktInfo {
                destination: IpAddr::V4([255, 255, 255, 255]),
                local_address: IpAddr::V4([10, 0, 2, 15]),
                ifindex: 2,
            }),
        });
        write_msghdr(&mut mem, 500, 564, 600, 16, 700, 64);
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvmsg,
                [s4, 500, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            4
        );
        let mut ctl_len_out = [0u8; 8];
        mem.read(540, &mut ctl_len_out).unwrap();
        assert_eq!(u64::from_le_bytes(ctl_len_out), 32); // CMSG_SPACE(12)
        let mut rctl4 = [0u8; 32];
        mem.read(700, &mut rctl4).unwrap();
        assert_eq!(u64::from_le_bytes(rctl4[0..8].try_into().unwrap()), 28);
        assert_eq!(i32::from_le_bytes(rctl4[8..12].try_into().unwrap()), 0);
        assert_eq!(i32::from_le_bytes(rctl4[12..16].try_into().unwrap()), 8);
        assert_eq!(i32::from_le_bytes(rctl4[16..20].try_into().unwrap()), 2);
        assert_eq!(&rctl4[20..24], &[10, 0, 2, 15]);
        assert_eq!(&rctl4[24..28], &[255, 255, 255, 255]);

        // Bind s6, test IPV6_PKTINFO receive cmsg.
        let local_v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let peer_v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        write_sockaddr_in6(&mut mem, 160, local_v6, 40001);
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Bind,
                [s6, 160, 28, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        plat.net.udp_pktinfo_queue.lock().push(UdpRecvPacket {
            data: Bytes::from_static(b"pkt6"),
            peer: SocketAddr {
                ip: IpAddr::V6(peer_v6),
                port: 443,
            },
            original_len: 4,
            pktinfo: Some(UdpPktInfo {
                destination: IpAddr::V6(local_v6),
                local_address: IpAddr::V6(local_v6),
                ifindex: 2,
            }),
        });
        write_msghdr(&mut mem, 500, 564, 600, 16, 700, 64);
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvmsg,
                [s6, 500, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            4
        );
        mem.read(540, &mut ctl_len_out).unwrap();
        assert_eq!(u64::from_le_bytes(ctl_len_out), 40); // CMSG_SPACE(20)
        let mut rctl6 = [0u8; 40];
        mem.read(700, &mut rctl6).unwrap();
        assert_eq!(u64::from_le_bytes(rctl6[0..8].try_into().unwrap()), 36);
        assert_eq!(i32::from_le_bytes(rctl6[8..12].try_into().unwrap()), 41);
        assert_eq!(i32::from_le_bytes(rctl6[12..16].try_into().unwrap()), 50);
        assert_eq!(&rctl6[16..32], &local_v6);
        assert_eq!(i32::from_le_bytes(rctl6[32..36].try_into().unwrap()), 2);

        // 4. MSG_ERRQUEUE empty -> EAGAIN; populated -> POLLERR, sock_extended_err + offender + MSG_ERRQUEUE flag.
        write_msghdr(&mut mem, 500, 564, 600, 32, 700, 64);
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvmsg,
                [s4, 500, MSG_ERRQUEUE, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            EAGAIN.wrapping_neg()
        );

        plat.net.udp_errqueue.lock().push(UdpRecvError {
            errno: EMSGSIZE as u32,
            origin: 2, // SO_EE_ORIGIN_ICMP
            icmp_type: 3,
            icmp_code: 4,
            info: 1280,
            data: 0,
            offender: IpAddr::V4([192, 0, 2, 1]),
            offender_ifindex: 2,
            peer: SocketAddr {
                ip: IpAddr::V4([198, 51, 100, 1]),
                port: 443,
            },
            payload: Bytes::from_static(b"mtu-probe"),
            original_len: 9,
        });

        // Ppoll observes POLLERR when errqueue is non-empty (across both x86_64 and aarch64).
        let mut pfd = [0u8; 8];
        pfd[0..4].copy_from_slice(&(s4 as i32).to_le_bytes());
        pfd[4..6].copy_from_slice(&POLLIN.to_le_bytes());
        mem.write(900, &pfd).unwrap();
        mem.write(916, &[0u8; 16]).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Ppoll,
                [900, 1, 916, 0, 8, 0],
                &mut mem,
                &mut plat,
            ),
            1
        );
        mem.read(900, &mut pfd).unwrap();
        assert_eq!(
            i16::from_le_bytes(pfd[6..8].try_into().unwrap()) & POLLERR,
            POLLERR
        );

        // Write msg_name pointer at offset 0 of msghdr so offender and original peer are both verified.
        write_msghdr(&mut mem, 500, 564, 600, 32, 700, 64);
        mem.write(500, &1000u64.to_le_bytes()).unwrap();
        mem.write(508, &16u32.to_le_bytes()).unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvmsg,
                [s4, 500, MSG_ERRQUEUE, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            9
        );
        let mut rflags = [0u8; 4];
        mem.read(548, &mut rflags).unwrap();
        assert_eq!(
            u32::from_le_bytes(rflags) & (MSG_ERRQUEUE as u32),
            MSG_ERRQUEUE as u32
        );
        assert_eq!(u32::from_le_bytes(rflags) & MSG_CTRUNC, 0);
        mem.read(540, &mut ctl_len_out).unwrap();
        assert_eq!(u64::from_le_bytes(ctl_len_out), 48); // CMSG_SPACE(16 + 16)
        let mut err_cmsg = [0u8; 48];
        mem.read(700, &mut err_cmsg).unwrap();
        assert_eq!(u64::from_le_bytes(err_cmsg[0..8].try_into().unwrap()), 48);
        assert_eq!(i32::from_le_bytes(err_cmsg[8..12].try_into().unwrap()), 0);
        assert_eq!(i32::from_le_bytes(err_cmsg[12..16].try_into().unwrap()), 11);
        assert_eq!(
            u32::from_le_bytes(err_cmsg[16..20].try_into().unwrap()),
            EMSGSIZE as u32
        );
        assert_eq!(err_cmsg[20], 2); // SO_EE_ORIGIN_ICMP
        assert_eq!(err_cmsg[21], 3); // icmp_type
        assert_eq!(err_cmsg[22], 4); // icmp_code
        assert_eq!(
            u32::from_le_bytes(err_cmsg[24..28].try_into().unwrap()),
            1280
        );
        // Offender sockaddr_in starts at offset 32.
        assert_eq!(
            u16::from_le_bytes(err_cmsg[32..34].try_into().unwrap()),
            AF_INET as u16
        );
        assert_eq!(&err_cmsg[36..40], &[192, 0, 2, 1]);
        // Original destination peer in msg_name.
        let mut peer_out = [0u8; 16];
        mem.read(1000, &mut peer_out).unwrap();
        assert_eq!(u16::from_be_bytes(peer_out[2..4].try_into().unwrap()), 443);
        assert_eq!(&peer_out[4..8], &[198, 51, 100, 1]);

        // IPv6 MSG_ERRQUEUE delivers IPV6_RECVERR with sockaddr_in6 offender (including scope_id for link-local).
        let link_local_router = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        plat.net.udp_errqueue.lock().push(UdpRecvError {
            errno: ECONNREFUSED as u32,
            origin: 3, // SO_EE_ORIGIN_ICMP6
            icmp_type: 1,
            icmp_code: 4,
            info: 0,
            data: 0,
            offender: IpAddr::V6(link_local_router),
            offender_ifindex: 2,
            peer: SocketAddr {
                ip: IpAddr::V6(peer_v6),
                port: 443,
            },
            payload: Bytes::new(),
            original_len: 0,
        });
        write_msghdr(&mut mem, 500, 564, 600, 32, 700, 64);
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvmsg,
                [s6, 500, MSG_ERRQUEUE, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        mem.read(540, &mut ctl_len_out).unwrap();
        assert_eq!(u64::from_le_bytes(ctl_len_out), 64); // CMSG_SPACE(16 + 28)
        let mut err6_cmsg = [0u8; 64];
        mem.read(700, &mut err6_cmsg).unwrap();
        assert_eq!(u64::from_le_bytes(err6_cmsg[0..8].try_into().unwrap()), 60);
        assert_eq!(i32::from_le_bytes(err6_cmsg[8..12].try_into().unwrap()), 41);
        assert_eq!(
            i32::from_le_bytes(err6_cmsg[12..16].try_into().unwrap()),
            25
        );
        assert_eq!(
            u32::from_le_bytes(err6_cmsg[16..20].try_into().unwrap()),
            ECONNREFUSED as u32
        );
        assert_eq!(err6_cmsg[20], 3);
        assert_eq!(
            u16::from_le_bytes(err6_cmsg[32..34].try_into().unwrap()),
            AF_INET6 as u16
        );
        assert_eq!(&err6_cmsg[40..56], &link_local_router);
        assert_eq!(u32::from_le_bytes(err6_cmsg[56..60].try_into().unwrap()), 2);

        // Insufficient control buffer sets MSG_CTRUNC without faulting.
        plat.net.udp_errqueue.lock().push(UdpRecvError {
            errno: ECONNREFUSED as u32,
            origin: 2,
            icmp_type: 3,
            icmp_code: 3,
            info: 0,
            data: 0,
            offender: IpAddr::V4([192, 0, 2, 1]),
            offender_ifindex: 2,
            peer: SocketAddr {
                ip: IpAddr::V4([198, 51, 100, 1]),
                port: 443,
            },
            payload: Bytes::new(),
            original_len: 0,
        });
        write_msghdr(&mut mem, 500, 564, 600, 32, 700, 16);
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvmsg,
                [s4, 500, MSG_ERRQUEUE, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        mem.read(548, &mut rflags).unwrap();
        assert_eq!(u32::from_le_bytes(rflags) & MSG_CTRUNC, MSG_CTRUNC);
    }
}

#[test]
fn half_closed_unix_socketpair_poll_matches_linux_unix_poll() {
    const AF_UNIX: u64 = 1;
    const SOCK_STREAM: u64 = 1;
    const SOCK_SEQPACKET: u64 = 5;
    const SHUT_RD: u64 = 0;
    const SHUT_WR: u64 = 1;
    const POLLIN: u16 = 0x0001;
    const POLLOUT: u16 = 0x0004;
    const POLLHUP: u16 = 0x0010;
    const POLLRDNORM: u16 = 0x0040;
    const POLLRDHUP: u16 = 0x2000;

    for abi in [Abi::X86_64, Abi::Aarch64] {
        let mut proc = new_process(abi);
        let mut mem = Memory::new(4096);
        let mut plat = Platform {
            net: MockNet::default(),
            now: 0,
        };

        // 1. Chromium SandboxHostLinux::Init() pattern on SOCK_SEQPACKET:
        //    shutdown(child, SHUT_RD) + shutdown(browser, SHUT_WR).
        //    browser's read side is still open, so poll(browser, POLLIN) MUST NOT
        //    report POLLHUP until child closes its write end.
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Socketpair,
                [AF_UNIX, SOCK_SEQPACKET, 0, 64, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        let mut sv = [0u8; 8];
        mem.read(64, &mut sv).unwrap();
        let child = i32::from_le_bytes(sv[0..4].try_into().unwrap());
        let browser = i32::from_le_bytes(sv[4..8].try_into().unwrap());

        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Shutdown,
                [child as u64, SHUT_RD, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Shutdown,
                [browser as u64, SHUT_WR, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );

        // No message queued -> poll/ppoll for POLLIN (or POLLIN | POLLRDHUP) times out cleanly with 0.
        assert_eq!(
            poll_socket_events(
                &mut proc,
                abi,
                abi == Abi::X86_64,
                browser,
                POLLIN,
                &mut mem,
                &mut plat,
            ),
            (0, 0)
        );
        assert_eq!(
            poll_socket_events(
                &mut proc,
                abi,
                false,
                browser,
                POLLIN | POLLRDNORM | POLLRDHUP,
                &mut mem,
                &mut plat,
            ),
            (0, 0)
        );
        // POLLOUT still reports writable on SEND_SHUTDOWN (matching Linux unix_poll).
        assert_eq!(
            poll_socket_events(&mut proc, abi, false, browser, POLLOUT, &mut mem, &mut plat,),
            (1, POLLOUT)
        );

        // Child sends a message -> browser sees POLLIN without POLLHUP.
        mem.write(512, b"ping").unwrap();
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Sendto,
                [child as u64, 512, 4, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            4
        );
        assert_eq!(
            poll_socket_events(
                &mut proc,
                abi,
                abi == Abi::X86_64,
                browser,
                POLLIN,
                &mut mem,
                &mut plat,
            ),
            (1, POLLIN)
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Recvfrom,
                [browser as u64, 600, 16, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            4
        );
        let mut buf = [0u8; 4];
        mem.read(600, &mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        assert_eq!(
            poll_socket_events(&mut proc, abi, false, browser, POLLIN, &mut mem, &mut plat,),
            (0, 0)
        );

        // Once child closes its fd, both halves on browser are closed -> POLLHUP is raised.
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Close,
                [child as u64, 0, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            poll_socket_events(
                &mut proc,
                abi,
                false,
                browser,
                POLLIN | POLLRDHUP,
                &mut mem,
                &mut plat,
            ),
            (1, POLLIN | POLLHUP | POLLRDHUP)
        );
        assert_eq!(
            poll_socket_events(&mut proc, abi, false, browser, 0, &mut mem, &mut plat),
            (1, POLLHUP)
        );

        // 2. Half-close SOCK_STREAM pair: shutdown(a, SHUT_WR) -> b sees POLLIN | POLLRDHUP
        //    WITHOUT POLLHUP; then shutdown(b, SHUT_WR) raises POLLHUP.
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Socketpair,
                [AF_UNIX, SOCK_STREAM, 0, 64, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        mem.read(64, &mut sv).unwrap();
        let a = i32::from_le_bytes(sv[0..4].try_into().unwrap());
        let b = i32::from_le_bytes(sv[4..8].try_into().unwrap());

        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Shutdown,
                [a as u64, SHUT_WR, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            poll_socket_events(
                &mut proc,
                abi,
                false,
                b,
                POLLIN | POLLRDHUP,
                &mut mem,
                &mut plat,
            ),
            (1, POLLIN | POLLRDHUP)
        );
        assert_eq!(
            poll_socket_events(&mut proc, abi, false, b, POLLIN, &mut mem, &mut plat),
            (1, POLLIN)
        );

        // Local shutdown(b, SHUT_WR) closes the remaining direction -> POLLHUP.
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Shutdown,
                [b as u64, SHUT_WR, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            poll_socket_events(
                &mut proc,
                abi,
                false,
                b,
                POLLIN | POLLRDHUP,
                &mut mem,
                &mut plat,
            ),
            (1, POLLIN | POLLHUP | POLLRDHUP)
        );

        // 3. Half-close SOCK_STREAM followed by close(a) -> POLLHUP.
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Socketpair,
                [AF_UNIX, SOCK_STREAM, 0, 64, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        mem.read(64, &mut sv).unwrap();
        let a2 = i32::from_le_bytes(sv[0..4].try_into().unwrap());
        let b2 = i32::from_le_bytes(sv[4..8].try_into().unwrap());

        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Shutdown,
                [a2 as u64, SHUT_WR, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            poll_socket_events(
                &mut proc,
                abi,
                false,
                b2,
                POLLIN | POLLRDHUP,
                &mut mem,
                &mut plat,
            ),
            (1, POLLIN | POLLRDHUP)
        );
        assert_eq!(
            call_op(
                &mut proc,
                abi,
                Operation::Close,
                [a2 as u64, 0, 0, 0, 0, 0],
                &mut mem,
                &mut plat,
            ),
            0
        );
        assert_eq!(
            poll_socket_events(
                &mut proc,
                abi,
                false,
                b2,
                POLLIN | POLLRDHUP,
                &mut mem,
                &mut plat,
            ),
            (1, POLLIN | POLLHUP | POLLRDHUP)
        );
    }
}

#[test]
fn zero_byte_seqpacket_and_dgram_wake_poll_and_epoll_prequeued_and_concurrent() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;

    const AF_UNIX: u64 = 1;
    const SOCK_DGRAM: u64 = 2;
    const SOCK_SEQPACKET: u64 = 5;
    const SOCK_NONBLOCK: u64 = 0x0800;
    const EPOLL_CTL_ADD: u64 = 1;
    const EPOLLIN: u32 = 0x0001;
    const POLLIN: u16 = 0x0001;

    struct Wakes(AtomicUsize);
    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct CaptureThread(Option<Process<MockResources>>);
    impl Thread<MockResources> for CaptureThread {
        fn thread_pointer(&self) -> u64 {
            0
        }
        fn set_thread_pointer(&mut self, _: u64) -> Result<(), Denied> {
            Ok(())
        }
        fn stack_pointer(&self) -> u64 {
            0
        }
        fn spawn_thread(
            &mut self,
            child: Process<MockResources>,
            _: SpawnedThread,
        ) -> Result<(), SpawnError> {
            self.0 = Some(child);
            Ok(())
        }
    }

    fn spawn_sibling(
        proc: &mut Process<MockResources>,
        abi: Abi,
        mem: &mut Memory,
        plat: &mut Platform,
    ) -> Process<MockResources> {
        const CLONE_THREAD_FLAGS: u64 =
            0x0001_0000 | 0x0000_0100 | 0x0000_0200 | 0x0000_0400 | 0x0000_0800;
        let call = Call {
            number: syscall_num(abi, Operation::Clone),
            arguments: [CLONE_THREAD_FLAGS, 0x2000, 0, 0, 0, 0],
        };
        let mut capture = CaptureThread(None);
        match drive(dispatch(proc, call, mem, &mut capture, plat)) {
            ControlFlow::Continue(helios_linux::syscall::SyscallOutcome::Return(tid)) => {
                assert!(tid > 0 && tid < (1u64 << 32), "clone failed: {tid:#x}");
            }
            other => panic!("unexpected clone outcome: {other:?}"),
        }
        capture.0.expect("clone must hand back sibling thread")
    }

    for abi in [Abi::X86_64, Abi::Aarch64] {
        let ep_event_size = if abi == Abi::X86_64 { 12usize } else { 16usize };
        let ep_data_offset = if abi == Abi::X86_64 { 4usize } else { 8usize };

        for sock_type in [SOCK_SEQPACKET, SOCK_DGRAM] {
            let mut proc = new_process(abi);
            let mut mem = Memory::new(4096);
            let mut plat = Platform {
                net: MockNet::default(),
                now: 0,
            };

            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Socketpair,
                    [AF_UNIX, sock_type | SOCK_NONBLOCK, 0, 64, 0, 0],
                    &mut mem,
                    &mut plat,
                ),
                0
            );
            let mut sv = [0u8; 8];
            mem.read(64, &mut sv).unwrap();
            let sender = i32::from_le_bytes(sv[0..4].try_into().unwrap());
            let receiver = i32::from_le_bytes(sv[4..8].try_into().unwrap());

            let ep = call_op(
                &mut proc,
                abi,
                Operation::EpollCreate1,
                [0; 6],
                &mut mem,
                &mut plat,
            );
            let mut ev = [0u8; 16];
            ev[0..4].copy_from_slice(&EPOLLIN.to_le_bytes());
            ev[ep_data_offset..ep_data_offset + 8].copy_from_slice(&0x55u64.to_le_bytes());
            mem.write(128, &ev[..ep_event_size]).unwrap();
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::EpollCtl,
                    [ep, EPOLL_CTL_ADD, receiver as u64, 128, 0, 0],
                    &mut mem,
                    &mut plat,
                ),
                0
            );

            // 1. Pre-queued zero-byte packet is immediately visible to poll and epoll_wait.
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Sendto,
                    [sender as u64, 512, 0, 0, 0, 0],
                    &mut mem,
                    &mut plat,
                ),
                0
            );
            assert_eq!(
                poll_socket_events(
                    &mut proc,
                    abi,
                    abi == Abi::X86_64,
                    receiver,
                    POLLIN,
                    &mut mem,
                    &mut plat,
                ),
                (1, POLLIN)
            );
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::EpollPwait,
                    [ep, 320, 4, 0, 0, 8],
                    &mut mem,
                    &mut plat,
                ),
                1
            );
            let mut out_ev = [0u8; 16];
            mem.read(320, &mut out_ev[..ep_event_size]).unwrap();
            assert_eq!(
                u32::from_le_bytes(out_ev[0..4].try_into().unwrap()),
                EPOLLIN
            );
            // Consume the zero-byte packet, then verify nonblocking recv returns EAGAIN.
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Recvfrom,
                    [receiver as u64, 600, 16, 0, 0, 0],
                    &mut mem,
                    &mut plat,
                ),
                0
            );
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Recvfrom,
                    [receiver as u64, 600, 16, 0, 0, 0],
                    &mut mem,
                    &mut plat,
                ),
                (-(EAGAIN as i64)) as u64
            );

            // 2. Concurrent zero-byte packet wakes a parked ppoll(POLLIN).
            let mut writer_proc = spawn_sibling(&mut proc, abi, &mut mem, &mut plat);
            let mut writer_mem = Memory::new(4096);
            let mut writer_plat = Platform {
                net: MockNet::default(),
                now: 0,
            };

            let mut pollfd = [0u8; 8];
            pollfd[0..4].copy_from_slice(&receiver.to_le_bytes());
            pollfd[4..6].copy_from_slice(&POLLIN.to_le_bytes());
            mem.write(256, &pollfd).unwrap();

            {
                let wakes = Arc::new(Wakes(AtomicUsize::new(0)));
                let waker = Waker::from(Arc::clone(&wakes));
                let mut cx = Context::from_waker(&waker);
                let mut no_thread = NoThread;
                let mut poll_fut = core::pin::pin!(dispatch(
                    &mut proc,
                    Call {
                        number: syscall_num(abi, Operation::Ppoll),
                        arguments: [256, 1, 0, 0, 8, 0],
                    },
                    &mut mem,
                    &mut no_thread,
                    &mut plat,
                ));
                assert!(matches!(poll_fut.as_mut().poll(&mut cx), Poll::Pending));

                assert_eq!(
                    call_op(
                        &mut writer_proc,
                        abi,
                        Operation::Sendto,
                        [sender as u64, 512, 0, 0, 0, 0],
                        &mut writer_mem,
                        &mut writer_plat,
                    ),
                    0
                );
                assert!(
                    wakes.0.load(Ordering::SeqCst) >= 1,
                    "zero-byte send must wake parked ppoll"
                );
                match poll_fut.as_mut().poll(&mut cx) {
                    Poll::Ready(ControlFlow::Continue(
                        helios_linux::syscall::SyscallOutcome::Return(n),
                    )) => assert_eq!(n, 1),
                    other => {
                        panic!("expected parked ppoll to wake with 1 ready fd, got {other:?}")
                    }
                }
            }
            mem.read(256, &mut pollfd).unwrap();
            assert_eq!(u16::from_le_bytes(pollfd[6..8].try_into().unwrap()), POLLIN);
            assert_eq!(
                call_op(
                    &mut proc,
                    abi,
                    Operation::Recvfrom,
                    [receiver as u64, 600, 16, 0, 0, 0],
                    &mut mem,
                    &mut plat,
                ),
                0
            );

            // 3. Concurrent zero-byte packet wakes a parked level-triggered epoll_pwait.
            {
                let wakes = Arc::new(Wakes(AtomicUsize::new(0)));
                let waker = Waker::from(Arc::clone(&wakes));
                let mut cx = Context::from_waker(&waker);
                let mut no_thread = NoThread;
                let mut ep_fut = core::pin::pin!(dispatch(
                    &mut proc,
                    Call {
                        number: syscall_num(abi, Operation::EpollPwait),
                        arguments: [ep, 320, 4, (-1i32) as u32 as u64, 0, 8],
                    },
                    &mut mem,
                    &mut no_thread,
                    &mut plat,
                ));
                assert!(matches!(ep_fut.as_mut().poll(&mut cx), Poll::Pending));

                assert_eq!(
                    call_op(
                        &mut writer_proc,
                        abi,
                        Operation::Sendto,
                        [sender as u64, 512, 0, 0, 0, 0],
                        &mut writer_mem,
                        &mut writer_plat,
                    ),
                    0
                );
                assert!(
                    wakes.0.load(Ordering::SeqCst) >= 1,
                    "zero-byte send must wake parked epoll_pwait"
                );
                match ep_fut.as_mut().poll(&mut cx) {
                    Poll::Ready(ControlFlow::Continue(
                        helios_linux::syscall::SyscallOutcome::Return(n),
                    )) => assert_eq!(n, 1),
                    other => {
                        panic!("expected parked epoll_pwait to wake with 1 ready fd, got {other:?}")
                    }
                }
            }
            mem.read(320, &mut out_ev[..ep_event_size]).unwrap();
            assert_eq!(
                u32::from_le_bytes(out_ev[0..4].try_into().unwrap()),
                EPOLLIN
            );
        }
    }
}
