//! `helios:system/ipc` for the component host.
//!
//! Bounded duplex capability channels, `UserMemoryPool`-backed shared buffers,
//! and cross-ABI stream listeners served identically across every component
//! world that imports `helios:system/ipc`. Possession of a resource handle is
//! the sole authority needed to operate on it; handles carry no global
//! namespace and cross isolation boundaries solely through explicit grants.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use helios_hal::cpu::Cpu;
use wasmtime::component::{Accessor, HasSelf, Linker, Resource, WasmList};

use crate::ComponentHostNetwork;
use crate::wasmtime_adapter::bindings::ipc::bindings::helios::system::ipc as ipc_wit;

use super::{StoreData, lower_bytes_to_vec};

const IPC_INSTANCE: &str = "helios:system/ipc@0.1.0";

fn map_ipc_error(error: crate::IpcError) -> ipc_wit::IpcError {
    match error {
        crate::IpcError::Closed => ipc_wit::IpcError::Closed,
        crate::IpcError::TooManyAttachments { .. } => ipc_wit::IpcError::TooManyAttachments,
    }
}

fn map_buffer_error(error: crate::SharedBufferError) -> ipc_wit::BufferError {
    match error {
        crate::SharedBufferError::SizeExceeded { .. } => ipc_wit::BufferError::SizeExceeded,
        crate::SharedBufferError::PermissionDenied { .. } => ipc_wit::BufferError::PermissionDenied,
        crate::SharedBufferError::WriteSealed => ipc_wit::BufferError::WriteSealed,
        crate::SharedBufferError::OutOfBounds { .. } => ipc_wit::BufferError::OutOfBounds,
        crate::SharedBufferError::OutOfMemory => ipc_wit::BufferError::OutOfMemory,
    }
}

fn to_wit_buffer_rights(rights: crate::SharedBufferRights) -> ipc_wit::BufferRights {
    let mut out = ipc_wit::BufferRights::empty();
    if rights.contains(crate::SharedBufferRights::READ) {
        out |= ipc_wit::BufferRights::READ;
    }
    if rights.contains(crate::SharedBufferRights::WRITE) {
        out |= ipc_wit::BufferRights::WRITE;
    }
    out
}

fn from_wit_buffer_rights(rights: ipc_wit::BufferRights) -> crate::SharedBufferRights {
    let mut out = crate::SharedBufferRights::empty();
    if rights.contains(ipc_wit::BufferRights::READ) {
        out |= crate::SharedBufferRights::READ;
    }
    if rights.contains(ipc_wit::BufferRights::WRITE) {
        out |= crate::SharedBufferRights::WRITE;
    }
    out
}

pub(super) fn add_ipc_to_linker<CpuImpl, Net, StorageImpl, VsockImpl>(
    linker: &mut Linker<StoreData<CpuImpl, Net, StorageImpl, VsockImpl>>,
) -> wasmtime::Result<()>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    ipc_wit::add_to_linker::<_, HasSelf<StoreData<CpuImpl, Net, StorageImpl, VsockImpl>>>(
        linker,
        |state| state,
    )?;
    // Shadow `[method]endpoint.write` with a zero-copy `WasmList<u8>` view and
    // copy at most `IPC_MAX_CHUNK_BYTES` at a time from guest linear memory so
    // an arbitrary-sized guest slice cannot force an unbounded kernel-heap
    // allocation before bounded-channel backpressure engages.
    let mut instance = linker.instance(IPC_INSTANCE)?;
    instance.func_wrap_concurrent(
        "[method]endpoint.write",
        |accessor: &Accessor<StoreData<CpuImpl, Net, StorageImpl, VsockImpl>>,
         (endpoint, bytes): (Resource<crate::IpcEndpoint>, WasmList<u8>)| {
            Box::pin(async move {
                let shared = accessor.with(|mut access| {
                    Ok::<_, wasmtime::Error>(access.get().table.get(&endpoint)?.shared())
                })?;
                let total_len = bytes.len();
                if total_len == 0 {
                    let response = shared.write(&[]).await.map_err(map_ipc_error);
                    return Ok::<_, wasmtime::Error>((response,));
                }
                let mut offset = 0usize;
                let mut scratch = Vec::with_capacity(total_len.min(crate::IPC_MAX_CHUNK_BYTES));
                while offset < total_len {
                    let end = (offset + crate::IPC_MAX_CHUNK_BYTES).min(total_len);
                    accessor.with(|access| {
                        let slice = bytes.as_le_slice(&access);
                        scratch.clear();
                        scratch.extend_from_slice(&slice[offset..end]);
                    });
                    if let Err(err) = shared.write(&scratch).await {
                        return Ok((Err(map_ipc_error(err)),));
                    }
                    offset = end;
                }
                Ok((Ok(()),))
            })
        },
    )?;
    Ok(())
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> ipc_wit::Host
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn create_shared_buffer(
        &mut self,
        len: u64,
    ) -> wasmtime::Result<Result<Resource<crate::SharedBuffer>, ipc_wit::BufferError>> {
        match crate::SharedBuffer::new(len) {
            Ok(buffer) => Ok(Ok(self.table.push(buffer)?)),
            Err(error) => Ok(Err(map_buffer_error(error))),
        }
    }

    fn channel(
        &mut self,
    ) -> wasmtime::Result<(Resource<crate::IpcEndpoint>, Resource<crate::IpcEndpoint>)> {
        let (left, right) = crate::ipc_channel();
        let left_handle = self.table.push(left)?;
        let right_handle = self.table.push(right)?;
        Ok((left_handle, right_handle))
    }

    fn listen(
        &mut self,
        backlog: u32,
    ) -> wasmtime::Result<(Resource<crate::IpcListener>, Resource<crate::IpcConnector>)> {
        let (listener, connector) = crate::ipc_listener(backlog as usize);
        let listener_handle = self.table.push(listener)?;
        let connector_handle = self.table.push(connector)?;
        Ok((listener_handle, connector_handle))
    }

    fn take(&mut self, name: String) -> wasmtime::Result<Option<Resource<crate::IpcEndpoint>>> {
        match self.ipc_grants().take(&name) {
            Some(endpoint) => Ok(Some(self.table.push(endpoint)?)),
            None => Ok(None),
        }
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> ipc_wit::HostSharedBuffer
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn len(&mut self, buffer: Resource<crate::SharedBuffer>) -> wasmtime::Result<u64> {
        Ok(self.table.get(&buffer)?.len())
    }

    fn rights(
        &mut self,
        buffer: Resource<crate::SharedBuffer>,
    ) -> wasmtime::Result<ipc_wit::BufferRights> {
        Ok(to_wit_buffer_rights(self.table.get(&buffer)?.rights()))
    }

    fn is_write_sealed(&mut self, buffer: Resource<crate::SharedBuffer>) -> wasmtime::Result<bool> {
        Ok(self.table.get(&buffer)?.is_write_sealed())
    }

    fn attenuate(
        &mut self,
        buffer: Resource<crate::SharedBuffer>,
        rights: ipc_wit::BufferRights,
    ) -> wasmtime::Result<Resource<crate::SharedBuffer>> {
        let narrowed = self
            .table
            .get(&buffer)?
            .attenuate(from_wit_buffer_rights(rights));
        Ok(self.table.push(narrowed)?)
    }

    fn seal_write(
        &mut self,
        buffer: Resource<crate::SharedBuffer>,
    ) -> wasmtime::Result<Result<(), ipc_wit::BufferError>> {
        Ok(self
            .table
            .get(&buffer)?
            .seal_write()
            .map_err(map_buffer_error))
    }

    fn read_at(
        &mut self,
        buffer: Resource<crate::SharedBuffer>,
        offset: u64,
        len: u32,
    ) -> wasmtime::Result<Result<Vec<u8>, ipc_wit::BufferError>> {
        Ok(self
            .table
            .get(&buffer)?
            .read_vec(offset, len as usize)
            .map_err(map_buffer_error))
    }

    fn write_at(
        &mut self,
        buffer: Resource<crate::SharedBuffer>,
        offset: u64,
        bytes: Vec<u8>,
    ) -> wasmtime::Result<Result<(), ipc_wit::BufferError>> {
        Ok(self
            .table
            .get(&buffer)?
            .write_at(offset, &bytes)
            .map_err(map_buffer_error))
    }

    fn drop(&mut self, buffer: Resource<crate::SharedBuffer>) -> wasmtime::Result<()> {
        let _ = self.table.delete(buffer)?;
        Ok(())
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> ipc_wit::HostEndpoint
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn close_write(&mut self, endpoint: Resource<crate::IpcEndpoint>) -> wasmtime::Result<()> {
        self.table.get(&endpoint)?.close_write();
        Ok(())
    }

    fn drop(&mut self, endpoint: Resource<crate::IpcEndpoint>) -> wasmtime::Result<()> {
        let _ = self.table.delete(endpoint)?;
        Ok(())
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, U> ipc_wit::HostEndpointWithStore<U>
    for HasSelf<StoreData<CpuImpl, Net, StorageImpl, VsockImpl>>
where
    U: 'static,
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    async fn read(
        accessor: &Accessor<U, Self>,
        endpoint: Resource<crate::IpcEndpoint>,
        max_bytes: u32,
    ) -> wasmtime::Result<Result<Option<Vec<u8>>, ipc_wit::IpcError>> {
        let shared = accessor.with(|mut access| {
            Ok::<_, wasmtime::Error>(access.get().table.get(&endpoint)?.shared())
        })?;
        let response = shared
            .read(max_bytes)
            .await
            .map(|chunk| chunk.map(lower_bytes_to_vec))
            .map_err(map_ipc_error);
        Ok(response)
    }

    async fn write(
        accessor: &Accessor<U, Self>,
        endpoint: Resource<crate::IpcEndpoint>,
        bytes: Vec<u8>,
    ) -> wasmtime::Result<Result<(), ipc_wit::IpcError>> {
        let shared = accessor.with(|mut access| {
            Ok::<_, wasmtime::Error>(access.get().table.get(&endpoint)?.shared())
        })?;
        let response = shared.write(&bytes).await.map_err(map_ipc_error);
        Ok(response)
    }

    async fn recv_message(
        accessor: &Accessor<U, Self>,
        endpoint: Resource<crate::IpcEndpoint>,
        max_bytes: u32,
    ) -> wasmtime::Result<Result<Option<ipc_wit::Message>, ipc_wit::IpcError>> {
        let shared = accessor.with(|mut access| {
            Ok::<_, wasmtime::Error>(access.get().table.get(&endpoint)?.shared())
        })?;
        match shared.recv_message(max_bytes).await {
            Ok(None) => Ok(Ok(None)),
            Err(err) => Ok(Err(map_ipc_error(err))),
            Ok(Some(msg)) => {
                let attachments = accessor.with(|mut access| {
                    let table = &mut access.get().table;
                    let mut handles = Vec::with_capacity(msg.attachments.len());
                    for attachment in msg.attachments {
                        match attachment {
                            crate::IpcAttachment::SharedBuffer(buf) => {
                                handles.push(ipc_wit::Attachment::SharedBuffer(table.push(buf)?));
                            }
                            crate::IpcAttachment::GpuBuffer(buf) => {
                                handles.push(ipc_wit::Attachment::GpuBuffer(table.push(buf)?));
                            }
                            crate::IpcAttachment::GpuImage(image) => {
                                handles.push(ipc_wit::Attachment::GpuImage(table.push(image)?));
                            }
                            crate::IpcAttachment::Timeline(timeline) => {
                                handles.push(ipc_wit::Attachment::Timeline(table.push(timeline)?));
                            }
                            crate::IpcAttachment::SignalSource(source) => {
                                handles
                                    .push(ipc_wit::Attachment::SignalSource(table.push(source)?));
                            }
                        }
                    }
                    Ok::<_, wasmtime::Error>(handles)
                })?;
                Ok(Ok(Some(ipc_wit::Message {
                    bytes: lower_bytes_to_vec(msg.bytes),
                    attachments,
                })))
            }
        }
    }

    async fn send_message(
        accessor: &Accessor<U, Self>,
        endpoint: Resource<crate::IpcEndpoint>,
        bytes: Vec<u8>,
        attachments: Vec<ipc_wit::Attachment>,
    ) -> wasmtime::Result<Result<(), ipc_wit::IpcError>> {
        let (shared, extracted) = accessor.with(|mut access| {
            let table = &mut access.get().table;
            let shared = table.get(&endpoint)?.shared();
            let mut extracted = Vec::with_capacity(attachments.len());
            for attachment in attachments {
                match attachment {
                    ipc_wit::Attachment::SharedBuffer(handle) => {
                        let buffer = table.delete(handle)?;
                        extracted.push(crate::IpcAttachment::SharedBuffer(buffer));
                    }
                    ipc_wit::Attachment::GpuBuffer(handle) => {
                        let buffer = table.delete(handle)?;
                        extracted.push(crate::IpcAttachment::GpuBuffer(buffer));
                    }
                    ipc_wit::Attachment::GpuImage(handle) => {
                        let image = table.delete(handle)?;
                        extracted.push(crate::IpcAttachment::GpuImage(image));
                    }
                    ipc_wit::Attachment::Timeline(handle) => {
                        let timeline = table.delete(handle)?;
                        extracted.push(crate::IpcAttachment::Timeline(timeline));
                    }
                    ipc_wit::Attachment::SignalSource(handle) => {
                        let source = table.delete(handle)?;
                        extracted.push(crate::IpcAttachment::SignalSource(source));
                    }
                }
            }
            Ok::<_, wasmtime::Error>((shared, extracted))
        })?;
        let response = shared
            .send_message(&bytes, extracted)
            .await
            .map(|_| ())
            .map_err(map_ipc_error);
        Ok(response)
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> ipc_wit::HostListener
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn close(&mut self, listener: Resource<crate::IpcListener>) -> wasmtime::Result<()> {
        self.table.get(&listener)?.close();
        Ok(())
    }

    fn drop(&mut self, listener: Resource<crate::IpcListener>) -> wasmtime::Result<()> {
        let _ = self.table.delete(listener)?;
        Ok(())
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, U> ipc_wit::HostListenerWithStore<U>
    for HasSelf<StoreData<CpuImpl, Net, StorageImpl, VsockImpl>>
where
    U: 'static,
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    async fn accept(
        accessor: &Accessor<U, Self>,
        listener: Resource<crate::IpcListener>,
    ) -> wasmtime::Result<Result<Option<Resource<crate::IpcEndpoint>>, ipc_wit::IpcError>> {
        let shared = accessor.with(|mut access| {
            Ok::<_, wasmtime::Error>(access.get().table.get(&listener)?.shared())
        })?;
        match shared.accept().await {
            Ok(None) => Ok(Ok(None)),
            Err(err) => Ok(Err(map_ipc_error(err))),
            Ok(Some(endpoint)) => {
                let handle = accessor.with(|mut access| {
                    Ok::<_, wasmtime::Error>(access.get().table.push(endpoint)?)
                })?;
                Ok(Ok(Some(handle)))
            }
        }
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> ipc_wit::HostConnector
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn duplicate(
        &mut self,
        connector: Resource<crate::IpcConnector>,
    ) -> wasmtime::Result<Resource<crate::IpcConnector>> {
        let cloned = self.table.get(&connector)?.clone();
        Ok(self.table.push(cloned)?)
    }

    fn drop(&mut self, connector: Resource<crate::IpcConnector>) -> wasmtime::Result<()> {
        let _ = self.table.delete(connector)?;
        Ok(())
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, U> ipc_wit::HostConnectorWithStore<U>
    for HasSelf<StoreData<CpuImpl, Net, StorageImpl, VsockImpl>>
where
    U: 'static,
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    async fn connect(
        accessor: &Accessor<U, Self>,
        connector: Resource<crate::IpcConnector>,
    ) -> wasmtime::Result<Result<Resource<crate::IpcEndpoint>, ipc_wit::IpcError>> {
        let cloned = accessor.with(|mut access| {
            Ok::<_, wasmtime::Error>(access.get().table.get(&connector)?.clone())
        })?;
        match cloned.connect().await {
            Err(err) => Ok(Err(map_ipc_error(err))),
            Ok(endpoint) => {
                let handle = accessor.with(|mut access| {
                    Ok::<_, wasmtime::Error>(access.get().table.push(endpoint)?)
                })?;
                Ok(Ok(handle))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;
    use futures_lite::future::block_on;
    use wasmtime::Store;
    use wasmtime::component::HasSelf;

    use super::ipc_wit::{self, Host as _, HostConnector as _, HostSharedBuffer as _};
    use crate::test_support::TestCpu;
    use crate::wasmtime_adapter::component_host::service::test_store::{
        TestStoreData, store_data_authorized,
    };
    use crate::wasmtime_adapter::engine::build_component_engine_for_platform;
    use crate::{IpcEndpointGrants, ProcessAuthority, ipc_channel};

    fn ensure_test_user_pool() -> std::sync::MutexGuard<'static, ()> {
        crate::memory::test_pool::serialise()
    }

    #[test]
    fn host_ipc_channel_transfers_duplex_messages_and_closes_on_resource_drop() {
        let engine = build_component_engine_for_platform(&TestCpu::with_entropy(0x11)).unwrap();
        let data = store_data_authorized(ProcessAuthority::empty(), |_| {});
        let mut store = Store::new(&engine, data);

        let (left, right) = store.data_mut().channel().unwrap();
        block_on(store.run_concurrent(async |accessor| {
            <HasSelf<TestStoreData> as ipc_wit::HostEndpointWithStore<_>>::write(
                accessor,
                resource_borrow::as_own(&left),
                vec![1, 2, 3, 4],
            )
            .await
            .unwrap()
            .unwrap();
            let got = <HasSelf<TestStoreData> as ipc_wit::HostEndpointWithStore<_>>::read(
                accessor,
                resource_borrow::as_own(&right),
                16,
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(got, Some(vec![1, 2, 3, 4]));
        }))
        .unwrap();

        // Dropping `left` closes both directions for `right`.
        ipc_wit::HostEndpoint::drop(store.data_mut(), left).unwrap();
        block_on(store.run_concurrent(async |accessor| {
            let eof = <HasSelf<TestStoreData> as ipc_wit::HostEndpointWithStore<_>>::read(
                accessor,
                resource_borrow::as_own(&right),
                16,
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(eof, None);
            let closed = <HasSelf<TestStoreData> as ipc_wit::HostEndpointWithStore<_>>::write(
                accessor,
                resource_borrow::as_own(&right),
                vec![9],
            )
            .await
            .unwrap();
            assert!(matches!(closed, Err(ipc_wit::IpcError::Closed)));
        }))
        .unwrap();
        ipc_wit::HostEndpoint::drop(store.data_mut(), right).unwrap();
    }

    #[test]
    fn host_ipc_take_claims_granted_endpoint_once_and_delivers_parent_frames() {
        let engine = build_component_engine_for_platform(&TestCpu::with_entropy(0x22)).unwrap();
        let (parent_end, child_end) = ipc_channel();
        let mut grants = IpcEndpointGrants::new();
        grants.insert("rpc", child_end).unwrap();

        let data = store_data_authorized(ProcessAuthority::empty(), |_| {}).with_ipc_grants(grants);
        let mut store = Store::new(&engine, data);

        assert!(
            store
                .data_mut()
                .take(String::from("missing"))
                .unwrap()
                .is_none()
        );
        let claimed = store
            .data_mut()
            .take(String::from("rpc"))
            .unwrap()
            .expect("granted endpoint must be claimable once");
        assert!(
            store
                .data_mut()
                .take(String::from("rpc"))
                .unwrap()
                .is_none(),
            "second take of the same grant name must return None"
        );

        let payload = "你好・こんにちは・안녕하세요".as_bytes().to_vec();
        block_on(parent_end.write(&payload)).unwrap();
        parent_end.close_write();

        block_on(store.run_concurrent(async |accessor| {
            let received = <HasSelf<TestStoreData> as ipc_wit::HostEndpointWithStore<_>>::read(
                accessor,
                resource_borrow::as_own(&claimed),
                128,
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(received, Some(payload));
            let eof = <HasSelf<TestStoreData> as ipc_wit::HostEndpointWithStore<_>>::read(
                accessor,
                resource_borrow::as_own(&claimed),
                128,
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(eof, None);
        }))
        .unwrap();

        ipc_wit::HostEndpoint::drop(store.data_mut(), claimed).unwrap();
    }

    #[test]
    fn host_ipc_shared_buffer_create_attenuate_seal_and_pass_between_components() {
        let _pool_turn = ensure_test_user_pool();
        let engine = build_component_engine_for_platform(&TestCpu::with_entropy(0x44)).unwrap();
        let data = store_data_authorized(ProcessAuthority::empty(), |_| {});
        let mut store = Store::new(&engine, data);

        // Create a listener/connector pair and establish a Wasm <-> Wasm connection.
        let (listener, connector) = store.data_mut().listen(4).unwrap();
        let connector_dup = store
            .data_mut()
            .duplicate(resource_borrow::as_own(&connector))
            .unwrap();

        let (client_ep, server_ep) = block_on(store.run_concurrent(async |accessor| {
            let client = <HasSelf<TestStoreData> as ipc_wit::HostConnectorWithStore<_>>::connect(
                accessor,
                resource_borrow::as_own(&connector_dup),
            )
            .await
            .unwrap()
            .unwrap();
            let server = <HasSelf<TestStoreData> as ipc_wit::HostListenerWithStore<_>>::accept(
                accessor,
                resource_borrow::as_own(&listener),
            )
            .await
            .unwrap()
            .unwrap()
            .expect("accepted connection");
            (client, server)
        }))
        .unwrap();

        // Create a shared buffer, write data, attenuate to READ-only, and send it.
        let buf = store
            .data_mut()
            .create_shared_buffer(4096)
            .unwrap()
            .unwrap();
        assert_eq!(
            store.data_mut().len(resource_borrow::as_own(&buf)).unwrap(),
            4096
        );
        assert_eq!(
            store
                .data_mut()
                .rights(resource_borrow::as_own(&buf))
                .unwrap(),
            ipc_wit::BufferRights::READ | ipc_wit::BufferRights::WRITE
        );
        store
            .data_mut()
            .write_at(
                resource_borrow::as_own(&buf),
                16,
                b"hello-wasm-shm".to_vec(),
            )
            .unwrap()
            .unwrap();
        let ro_handle = store
            .data_mut()
            .attenuate(resource_borrow::as_own(&buf), ipc_wit::BufferRights::READ)
            .unwrap();

        let received = block_on(store.run_concurrent(async |accessor| {
            <HasSelf<TestStoreData> as ipc_wit::HostEndpointWithStore<_>>::send_message(
                accessor,
                resource_borrow::as_own(&server_ep),
                b"keymap".to_vec(),
                vec![ipc_wit::Attachment::SharedBuffer(ro_handle)],
            )
            .await
            .unwrap()
            .unwrap();
            <HasSelf<TestStoreData> as ipc_wit::HostEndpointWithStore<_>>::recv_message(
                accessor,
                resource_borrow::as_own(&client_ep),
                64,
            )
            .await
            .unwrap()
            .unwrap()
            .expect("message with shared buffer")
        }))
        .unwrap();

        assert_eq!(received.bytes, b"keymap");
        assert_eq!(received.attachments.len(), 1);
        let ipc_wit::Attachment::SharedBuffer(rx_buf) =
            received.attachments.into_iter().next().unwrap()
        else {
            panic!("expected SharedBuffer attachment");
        };

        // Receiver sees READ-only rights and live coherent contents.
        assert_eq!(
            store
                .data_mut()
                .rights(resource_borrow::as_own(&rx_buf))
                .unwrap(),
            ipc_wit::BufferRights::READ
        );
        assert_eq!(
            store
                .data_mut()
                .read_at(resource_borrow::as_own(&rx_buf), 16, 14)
                .unwrap()
                .unwrap(),
            b"hello-wasm-shm"
        );
        assert_eq!(
            store
                .data_mut()
                .write_at(resource_borrow::as_own(&rx_buf), 0, vec![1])
                .unwrap()
                .unwrap_err(),
            ipc_wit::BufferError::PermissionDenied
        );

        // Writer seals the buffer; subsequent writes fail with WriteSealed.
        store
            .data_mut()
            .seal_write(resource_borrow::as_own(&buf))
            .unwrap()
            .unwrap();
        assert!(
            store
                .data_mut()
                .is_write_sealed(resource_borrow::as_own(&rx_buf))
                .unwrap()
        );
        assert_eq!(
            store
                .data_mut()
                .write_at(resource_borrow::as_own(&buf), 0, vec![2])
                .unwrap()
                .unwrap_err(),
            ipc_wit::BufferError::WriteSealed
        );

        ipc_wit::HostSharedBuffer::drop(store.data_mut(), rx_buf).unwrap();
        ipc_wit::HostSharedBuffer::drop(store.data_mut(), buf).unwrap();
        ipc_wit::HostEndpoint::drop(store.data_mut(), client_ep).unwrap();
        ipc_wit::HostEndpoint::drop(store.data_mut(), server_ep).unwrap();
        ipc_wit::HostConnector::drop(store.data_mut(), connector).unwrap();
        ipc_wit::HostConnector::drop(store.data_mut(), connector_dup).unwrap();
        ipc_wit::HostListener::close(store.data_mut(), resource_borrow::as_own(&listener)).unwrap();
        ipc_wit::HostListener::drop(store.data_mut(), listener).unwrap();
    }

    #[test]
    fn host_ipc_transfers_gpu_buffer_image_and_sync_capabilities() {
        use crate::exec::{Notify, SignalTimeline as _, Timeline as _, TimelineSource};
        use crate::gpu::{BlobShared, GpuBuffer};
        use crate::wasmtime_adapter::bindings::gpu::bindings::helios::system::gpu::{
            self as gpu_wit, Host as _, HostImageBuffer as _,
        };
        use helios_hal::display::{BlobId, DisplayMode, PixelFormat};
        use triomphe::Arc;

        let engine = build_component_engine_for_platform(&TestCpu::with_entropy(0x55)).unwrap();
        let data = store_data_authorized(ProcessAuthority::empty(), |_| {});
        let mut store = Store::new(&engine, data);

        let blob = Arc::new(BlobShared::for_test(
            BlobId::new(99),
            4096,
            Arc::new(Notify::new()),
        ));
        let implicit_src = TimelineSource::new(0);
        blob.set_implicit_fence(implicit_src.reader());

        let gpu_buf = GpuBuffer::new(&blob);
        let gpu_img = gpu_buf
            .image(
                DisplayMode {
                    width: 4,
                    height: 4,
                },
                PixelFormat::Rgba8888,
                0,
                16,
            )
            .unwrap();
        let acquire_src = TimelineSource::new(0);
        let release_src = TimelineSource::new(0);
        let release_reader = release_src.reader();

        let (left, right) = store.data_mut().channel().unwrap();
        let buf_res = store.data_mut().table.push(gpu_buf).unwrap();
        let img_res = store.data_mut().table.push(gpu_img).unwrap();
        let tl_res = store.data_mut().table.push(acquire_src.reader()).unwrap();
        let sig_res = store.data_mut().table.push(release_src).unwrap();

        let received = block_on(store.run_concurrent(async |accessor| {
            <HasSelf<TestStoreData> as ipc_wit::HostEndpointWithStore<_>>::send_message(
                accessor,
                resource_borrow::as_own(&left),
                b"dmabuf-frame".to_vec(),
                vec![
                    ipc_wit::Attachment::GpuBuffer(buf_res),
                    ipc_wit::Attachment::GpuImage(img_res),
                    ipc_wit::Attachment::Timeline(tl_res),
                    ipc_wit::Attachment::SignalSource(sig_res),
                ],
            )
            .await
            .unwrap()
            .unwrap();
            <HasSelf<TestStoreData> as ipc_wit::HostEndpointWithStore<_>>::recv_message(
                accessor,
                resource_borrow::as_own(&right),
                64,
            )
            .await
            .unwrap()
            .unwrap()
            .expect("received message")
        }))
        .unwrap();

        assert_eq!(received.bytes, b"dmabuf-frame");
        assert_eq!(received.attachments.len(), 4);
        let mut it = received.attachments.into_iter();
        let ipc_wit::Attachment::GpuBuffer(rx_buf) = it.next().unwrap() else {
            panic!("expected GpuBuffer");
        };
        let ipc_wit::Attachment::GpuImage(rx_img) = it.next().unwrap() else {
            panic!("expected GpuImage");
        };
        let ipc_wit::Attachment::Timeline(rx_tl) = it.next().unwrap() else {
            panic!("expected Timeline");
        };
        let ipc_wit::Attachment::SignalSource(rx_sig) = it.next().unwrap() else {
            panic!("expected SignalSource");
        };

        // Inspect GpuBuffer size, implicit readiness timeline, and mint a GpuImage via WIT.
        assert_eq!(
            store
                .data_mut()
                .size(resource_borrow::as_own(&rx_buf))
                .unwrap(),
            4096
        );
        let ready_tl = store
            .data_mut()
            .ready(resource_borrow::as_own(&rx_buf))
            .unwrap();
        assert_eq!(store.data().table.get(&ready_tl).unwrap().value(), Ok(0));
        implicit_src.signal(1).unwrap();
        assert_eq!(store.data().table.get(&ready_tl).unwrap().value(), Ok(1));

        let minted = store
            .data_mut()
            .image(
                resource_borrow::as_own(&rx_buf),
                gpu_wit::ImageLayout {
                    width: 16,
                    height: 16,
                    format: gpu_wit::PixelFormat::Bgra8888,
                    offset: 0,
                    stride: 64,
                },
            )
            .unwrap()
            .expect("mint GpuImage from imported GpuBuffer");
        let desc = store
            .data_mut()
            .describe_image(resource_borrow::as_own(&minted))
            .unwrap();
        assert_eq!(
            (desc.width, desc.height, desc.offset, desc.stride),
            (16, 16, 0, 64)
        );
        assert!(matches!(desc.format, gpu_wit::PixelFormat::Bgra8888));

        let img_desc = store
            .data_mut()
            .describe_image(resource_borrow::as_own(&rx_img))
            .unwrap();
        assert_eq!((img_desc.width, img_desc.height), (4, 4));

        // Verify explicit acquire and release timeline handles round-tripped live.
        acquire_src.signal(1).unwrap();
        assert_eq!(store.data().table.get(&rx_tl).unwrap().value(), Ok(1));
        store.data().table.get(&rx_sig).unwrap().signal(3).unwrap();
        assert_eq!(release_reader.value(), Ok(3));

        // Releasing all buffer and image handles unpins the blob cleanly.
        assert!(blob.is_retained());
        gpu_wit::HostImageBuffer::drop(store.data_mut(), rx_buf).unwrap();
        gpu_wit::HostImage::drop(store.data_mut(), rx_img).unwrap();
        assert!(blob.is_retained());
        gpu_wit::HostImage::drop(store.data_mut(), minted).unwrap();
        assert!(!blob.is_retained());

        let _ = store.data_mut().table.delete(ready_tl).unwrap();
        let _ = store.data_mut().table.delete(rx_tl).unwrap();
        let _ = store.data_mut().table.delete(rx_sig).unwrap();
        ipc_wit::HostEndpoint::drop(store.data_mut(), left).unwrap();
        ipc_wit::HostEndpoint::drop(store.data_mut(), right).unwrap();
    }

    #[test]
    fn add_ipc_to_linker_shadows_endpoint_write_with_chunked_wasm_list() {
        let engine = build_component_engine_for_platform(&TestCpu::with_entropy(0x33)).unwrap();
        let mut linker = wasmtime::component::Linker::<TestStoreData>::new(&engine);
        linker.allow_shadowing(true);
        super::add_ipc_to_linker(&mut linker)
            .expect("add_ipc_to_linker must register and shadow endpoint.write");
    }

    mod resource_borrow {
        use wasmtime::component::Resource;
        pub(super) fn as_own<T: 'static>(resource: &Resource<T>) -> Resource<T> {
            Resource::new_borrow(resource.rep())
        }
    }
}
