use super::*;
use crate::ComponentHostNetwork;

/// How many bytes one poll of a stream consumer takes from a write of
/// `remaining` bytes: the whole write when it fits `limit`, `limit`
/// otherwise.
pub(super) const fn bounded_chunk_len(remaining: usize, limit: usize) -> usize {
    if remaining < limit { remaining } else { limit }
}

/// Takes at most `limit` bytes of the guest's pending write into an owned
/// buffer, empty when the write is. The reservation is the chunk, never the
/// write, so what a consumer holds does not depend on the guest's length;
/// every consumer that copies a write out of guest memory reads through
/// this and names the bound of its own sink.
///
/// `Source::read` advances the write by what it moved, and a consumer that
/// reports `Completed` ends the guest's `stream.write` with that count: a
/// guest that writes once and does not loop loses the rest.
pub(super) fn read_bounded_chunk<T: 'static>(
    source: &mut Source<'_, u8>,
    store: &mut StoreContextMut<'_, T>,
    limit: usize,
) -> Result<Vec<u8>> {
    let len = bounded_chunk_len(source.remaining(&mut *store)?, limit);
    let mut bytes = Vec::with_capacity(len);
    if len != 0 {
        source.read(&mut *store, &mut bytes)?;
    }
    Ok(bytes)
}

pub(super) struct SerialStreamConsumer<T, CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    pub(super) getter: fn(&mut T) -> &mut StoreData<CpuImpl, Net, StorageImpl, VsockImpl>,
    pub(super) stream: OutputStreamKind,
    pub(super) result: Option<oneshot::Sender<core::result::Result<(), cli_types::ErrorCode>>>,
    /// Cached child pipe writer for `ComponentOutputSink::Child`, avoiding
    /// handle clone/drop atomics on every `poll_consume`.
    pub(super) child_writer: Option<crate::ByteWriter>,
    pub(super) write_wait: Option<crate::ByteWriteWait>,
    /// The debug console's transmit wait, kept armed across polls so a
    /// serial sink parked on a busy port is woken by its release.
    pub(super) serial_wait: Option<crate::NotifyWaiter>,
}

impl<T, CpuImpl, Net, StorageImpl, VsockImpl> Unpin
    for SerialStreamConsumer<T, CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
}

impl<T, CpuImpl, Net, StorageImpl, VsockImpl>
    SerialStreamConsumer<T, CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    pub(super) fn new(
        getter: fn(&mut T) -> &mut StoreData<CpuImpl, Net, StorageImpl, VsockImpl>,
        result: oneshot::Sender<core::result::Result<(), cli_types::ErrorCode>>,
        stream: OutputStreamKind,
    ) -> Self {
        Self {
            getter,
            stream,
            result: Some(result),
            child_writer: None,
            write_wait: None,
            serial_wait: None,
        }
    }

    pub(super) fn complete(&mut self, result: core::result::Result<(), cli_types::ErrorCode>) {
        if let Some(tx) = self.result.take() {
            let _ = tx.send(result);
        }
    }
}

impl<T, CpuImpl, Net, StorageImpl, VsockImpl> Drop
    for SerialStreamConsumer<T, CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn drop(&mut self) {
        self.complete(Ok(()));
    }
}

impl<T: 'static, CpuImpl, Net, StorageImpl, VsockImpl> StreamConsumer<T>
    for SerialStreamConsumer<T, CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    type Item = u8;

    /// Deliver local and child-pipe output directly from the stream's source
    /// buffer without intermediate kernel heap allocations.
    ///
    /// A child-pipe sink is bounded, so when its ring buffer is full the
    /// unconsumed tail remains in the guest's source buffer while `write_wait`
    /// keeps the waker armed; the poll after the wake continues from the exact
    /// remaining slice. A vanished reader is swallowed like a POSIX write to a
    /// closed pipe with SIGPIPE suppressed.
    fn poll_consume(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut store: wasmtime::StoreContextMut<'_, T>,
        source: Source<'_, Self::Item>,
        finish: bool,
    ) -> Poll<Result<StreamResult>> {
        let consumer = &mut *self;
        if let Some(writer) = consumer.child_writer.as_ref() {
            return poll_consume_child_pipe(writer, &mut consumer.write_wait, cx, store, source);
        }

        let mut child_writer = None;
        let mut is_file = false;
        let local_output = {
            let state = (consumer.getter)(store.data_mut());
            match state
                .output_mode()
                .sink(consumer.stream, state.instance().id())
            {
                crate::ComponentOutputSink::Local(sink) => Some((
                    sink,
                    state.cpu.clone(),
                    state.runtime_state.clone(),
                    state.serial_writer(),
                    state.serial_trace_mirror(consumer.stream),
                )),
                crate::ComponentOutputSink::Child(writer) => {
                    child_writer = Some(writer.clone());
                    None
                }
                crate::ComponentOutputSink::File(_) => {
                    is_file = true;
                    None
                }
            }
        };
        if let Some((sink, cpu, runtime, writer, line_mirror)) = local_output {
            if finish {
                return Poll::Ready(Ok(StreamResult::Cancelled));
            }
            // Arm before trying the port. Unconsumed bytes remain owned by
            // the stream while it is parked; no guest borrow survives a poll.
            let wait = consumer
                .serial_wait
                .get_or_insert_with(|| writer.debug_serial_output_waiter());
            let mut source = source.as_direct(store);
            loop {
                let bytes = source.remaining()?;
                if bytes.is_empty() {
                    return Poll::Ready(Ok(StreamResult::Completed));
                }
                let written =
                    sink.write_mirrored(&cpu, &runtime, writer, line_mirror.as_ref(), bytes);
                source.mark_read(written);
                if source.remaining()?.is_empty() {
                    return Poll::Ready(Ok(StreamResult::Completed));
                }
                match writer.poll_debug_serial_output_ready(cx, wait) {
                    Poll::Ready(()) => continue,
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
        if let Some(writer) = child_writer {
            let writer = consumer.child_writer.insert(writer);
            return poll_consume_child_pipe(writer, &mut consumer.write_wait, cx, store, source);
        }
        if is_file {
            debug_assert!(
                false,
                "file-backed component output must use FileStdioWriteConsumer"
            );
            tracing::error!("SerialStreamConsumer reached a file-backed output sink");
        }
        Poll::Ready(Ok(StreamResult::Completed))
    }
}

fn poll_consume_child_pipe<T: 'static>(
    writer: &crate::ByteWriter,
    write_wait: &mut Option<crate::ByteWriteWait>,
    cx: &mut Context<'_>,
    store: wasmtime::StoreContextMut<'_, T>,
    source: Source<'_, u8>,
) -> Poll<Result<StreamResult>> {
    let mut direct = source.as_direct(store);
    loop {
        let bytes = direct.remaining()?;
        if bytes.is_empty() {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let wait = write_wait.get_or_insert_with(|| writer.wait_state());
        match writer.poll_write_slice(cx, wait, bytes) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(written)) => direct.mark_read(written),
            Poll::Ready(Err(_closed)) => {
                let len = bytes.len();
                direct.mark_read(len);
                return Poll::Ready(Ok(StreamResult::Completed));
            }
        }
    }
}

#[derive(Default)]
pub struct BytesStreamBuffer {
    pub(super) bytes: Bytes,
    pub(super) offset: usize,
}

impl BytesStreamBuffer {
    pub(super) fn new(bytes: Bytes) -> Self {
        Self { bytes, offset: 0 }
    }
}

// SAFETY: `take` passes only initialized `u8` bytes as `&[MaybeUninit<u8>]`
// and advances the buffer cursor by `count`.
unsafe impl WriteBuffer<u8> for BytesStreamBuffer {
    fn remaining(&self) -> &[u8] {
        &self.bytes[self.offset..]
    }

    fn skip(&mut self, count: usize) {
        assert!(count <= self.remaining().len());
        self.offset += count;
    }

    fn take(&mut self, count: usize, fun: &mut dyn FnMut(&[MaybeUninit<u8>])) {
        assert!(count <= self.remaining().len());
        let slice = &self.remaining()[..count];
        // SAFETY: `MaybeUninit<u8>` is `#[repr(transparent)]` over `u8`, `u8`
        // has no invalid bit patterns, and `slice` is fully initialized.
        let uninit = unsafe {
            core::slice::from_raw_parts(slice.as_ptr().cast::<MaybeUninit<u8>>(), slice.len())
        };
        fun(uninit);
        self.skip(count);
    }
}

/// Bridges a kernel [`ByteReader`](crate::ByteReader) to a wasmtime
/// component stream producer. Used for both `wasi:cli/stdin.read-via-stream`
/// (when spawn-mode hooks the child's stdin to the parent channel) and
/// `child.stdout` / `child.stderr` on the parent side.
///
/// Because `ByteReader::read` is async and `poll_produce` is sync, we
/// keep a pinned boxed future representing the in-flight read; every
/// poll drives it until a chunk is produced.
pub(crate) struct ChannelStreamProducer {
    pub(super) reader: crate::ByteReader,
    pub(super) read_wait: crate::ByteReadWait,
    pub(super) completion: Option<oneshot::Sender<()>>,
}

impl ChannelStreamProducer {
    pub(crate) fn new(reader: crate::ByteReader) -> Self {
        let read_wait = reader.wait_state();
        Self {
            reader,
            read_wait,
            completion: None,
        }
    }

    pub(crate) fn new_with_completion(
        reader: crate::ByteReader,
        completion: oneshot::Sender<()>,
    ) -> Self {
        let read_wait = reader.wait_state();
        Self {
            reader,
            read_wait,
            completion: Some(completion),
        }
    }

    pub(super) fn finish(&mut self) {
        if let Some(completion) = self.completion.take() {
            let _ = completion.send(());
        }
    }
}

impl Drop for ChannelStreamProducer {
    fn drop(&mut self) {
        self.finish();
    }
}

impl<T: 'static> StreamProducer<T> for ChannelStreamProducer {
    type Item = u8;
    type Buffer = BytesStreamBuffer;

    fn poll_produce(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut store: wasmtime::StoreContextMut<'_, T>,
        mut destination: Destination<'_, Self::Item, Self::Buffer>,
        finish: bool,
    ) -> Poll<Result<StreamResult>> {
        if finish {
            // Cancelling a read aborts only this read call; the stream
            // remains open until EOF (`Poll::Ready(None)`) or drop.
            return Poll::Ready(Ok(StreamResult::Cancelled));
        }

        let this = &mut *self;
        match destination.remaining(&mut store)? {
            Some(0) => match this.reader.poll_readable(cx, &mut this.read_wait) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(()) => {
                    if !this.reader.has_buffered_data()
                        && (this.reader.is_writer_closed() || this.reader.is_reader_closed())
                    {
                        this.finish();
                        Poll::Ready(Ok(StreamResult::Dropped))
                    } else {
                        Poll::Ready(Ok(StreamResult::Completed))
                    }
                }
            },
            Some(_) => {
                // Guest reader: copy directly from the channel ring buffer into
                // guest linear memory with zero kernel heap allocations.
                let mut direct = destination.as_direct(store, 0);
                let buf = direct.remaining()?;
                match this.reader.poll_read_into(cx, &mut this.read_wait, buf) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(0) => {
                        this.finish();
                        Poll::Ready(Ok(StreamResult::Dropped))
                    }
                    Poll::Ready(n) => {
                        direct.mark_written(n);
                        Poll::Ready(Ok(StreamResult::Completed))
                    }
                }
            }
            None => loop {
                match this.reader.poll_read(cx, &mut this.read_wait) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(None) => {
                        this.finish();
                        return Poll::Ready(Ok(StreamResult::Dropped));
                    }
                    Poll::Ready(Some(bytes)) => {
                        if bytes.is_empty() {
                            continue;
                        }
                        destination.set_buffer(BytesStreamBuffer::new(bytes));
                        return Poll::Ready(Ok(StreamResult::Completed));
                    }
                }
            },
        }
    }
}

/// Bridges a wasmtime component stream consumer to a kernel
/// [`ByteWriter`](crate::ByteWriter). Used for `child.stdin` so the
/// parent-supplied stream is copied directly into the child's stdin channel.
pub(crate) struct ChannelStreamConsumer {
    pub(super) writer: crate::ByteWriter,
    pub(super) completion: Option<oneshot::Sender<core::result::Result<(), ()>>>,
    /// True while the consumer parked with unread bytes remaining in the
    /// source stream so dropping mid-write reports `Err(())`.
    pub(super) undelivered: bool,
    pub(super) write_wait: Option<crate::ByteWriteWait>,
}

impl Unpin for ChannelStreamConsumer {}

impl ChannelStreamConsumer {
    pub(crate) fn new(
        writer: crate::ByteWriter,
        completion: oneshot::Sender<core::result::Result<(), ()>>,
    ) -> Self {
        Self {
            writer,
            completion: Some(completion),
            undelivered: false,
            write_wait: None,
        }
    }

    /// A consumer with no completion signal, for callers that only care that
    /// the channel closes once the stream ends.
    ///
    /// Dropping the consumer drops `writer`, and the last writer handle going
    /// away is what publishes end-of-stream to the reader — which is the whole
    /// signal an HTTP body needs.
    pub(crate) fn detached(writer: crate::ByteWriter) -> Self {
        Self {
            writer,
            completion: None,
            undelivered: false,
            write_wait: None,
        }
    }

    pub(super) fn finish(&mut self, result: core::result::Result<(), ()>) {
        if let Some(tx) = self.completion.take() {
            let _ = tx.send(result);
        }
    }
}

impl Drop for ChannelStreamConsumer {
    fn drop(&mut self) {
        let result = if self.undelivered { Err(()) } else { Ok(()) };
        self.finish(result);
    }
}

impl<T: 'static> StreamConsumer<T> for ChannelStreamConsumer {
    type Item = u8;

    /// Copy the parent's whole write directly from the source buffer into the
    /// child's stdin ring buffer with zero kernel heap allocations, parking on
    /// a full ring while unconsumed bytes stay in the source buffer.
    fn poll_consume(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        store: wasmtime::StoreContextMut<'_, T>,
        source: Source<'_, Self::Item>,
        _: bool,
    ) -> Poll<Result<StreamResult>> {
        let consumer = &mut *self;
        let mut direct = source.as_direct(store);
        loop {
            let bytes = direct.remaining()?;
            if bytes.is_empty() {
                consumer.undelivered = false;
                return Poll::Ready(Ok(StreamResult::Completed));
            }
            let wait = consumer
                .write_wait
                .get_or_insert_with(|| consumer.writer.wait_state());
            match consumer.writer.poll_write_slice(cx, wait, bytes) {
                Poll::Pending => {
                    consumer.undelivered = true;
                    return Poll::Pending;
                }
                Poll::Ready(Ok(written)) => {
                    direct.mark_read(written);
                    consumer.undelivered = !direct.remaining()?.is_empty();
                }
                Poll::Ready(Err(_closed)) => {
                    consumer.undelivered = false;
                    consumer.finish(Err(()));
                    return Poll::Ready(Ok(StreamResult::Dropped));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProcessAuthority;
    use crate::wasmtime_adapter::component_host::service::test_store::{
        TestStoreData, store_data_routed,
    };
    use futures_lite::future::block_on;
    use spin::Mutex;
    use wasmtime::AsContextMut;
    use wasmtime::component::StreamReader;

    /// A guest write several chunks long whose last chunk is short, with
    /// bytes that differ from one chunk to the next so a reordered or
    /// repeated chunk shows.
    fn long_guest_write() -> Vec<u8> {
        (0..3 * GUEST_IO_CHUNK_BYTES + 17)
            .map(|index| (index % 251) as u8)
            .collect()
    }

    fn async_engine() -> wasmtime::Engine {
        let mut config = wasmtime::Config::new();
        config.wasm_component_model(true);
        config.wasm_component_model_async(true);
        wasmtime::Engine::new(&config).expect("an engine with the component model async enabled")
    }

    /// Everything `reader` delivers until `total` bytes have arrived, as
    /// the chunks the sink was handed.
    async fn chunks_until(reader: &crate::ByteReader, total: usize) -> Vec<Bytes> {
        let mut chunks = Vec::new();
        let mut taken = 0;
        while taken < total {
            let chunk = reader
                .read()
                .await
                .expect("the sink delivers every byte before it closes");
            taken += chunk.len();
            chunks.push(chunk);
        }
        chunks
    }

    fn assert_arrived_in_bounded_chunks(chunks: &[Bytes], guest: &[u8]) {
        let lens: Vec<usize> = chunks.iter().map(Bytes::len).collect();
        assert_eq!(
            lens,
            [
                GUEST_IO_CHUNK_BYTES,
                GUEST_IO_CHUNK_BYTES,
                GUEST_IO_CHUNK_BYTES,
                17
            ],
            "each poll hands the sink one chunk, never the whole write"
        );
        let arrived: Vec<u8> = chunks
            .iter()
            .flat_map(|chunk| chunk.iter().copied())
            .collect();
        assert_eq!(arrived, guest, "every byte arrives, in order");
    }

    /// Wraps a consumer and records, for every `Completed` it reports, how
    /// many bytes of the guest's write were still unread: the guest's
    /// `stream.write` ends with that result, so a nonzero figure is a write
    /// that ended short. `pipe` loops, so only this sees it.
    struct ShortWriteProbe<C> {
        inner: C,
        left_at_completed: Arc<Mutex<Vec<usize>>>,
    }

    impl<T: 'static, C: StreamConsumer<T, Item = u8> + Unpin> StreamConsumer<T> for ShortWriteProbe<C> {
        type Item = u8;

        fn poll_consume(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            mut store: wasmtime::StoreContextMut<'_, T>,
            mut source: Source<'_, Self::Item>,
            finish: bool,
        ) -> Poll<Result<StreamResult>> {
            let this = &mut *self;
            let polled = Pin::new(&mut this.inner).poll_consume(
                cx,
                store.as_context_mut(),
                source.reborrow(),
                finish,
            );
            if let Poll::Ready(Ok(StreamResult::Completed)) = polled {
                let left = match source.remaining(&mut store) {
                    Ok(left) => left,
                    Err(err) => return Poll::Ready(Err(err)),
                };
                this.left_at_completed.lock().push(left);
            }
            polled
        }
    }

    #[test]
    fn a_write_larger_than_any_heap_asks_for_one_chunk() {
        // `usize::MAX` is a write no heap could hold: the reservation is
        // the chunk, whatever the guest says.
        assert_eq!(
            bounded_chunk_len(usize::MAX, GUEST_IO_CHUNK_BYTES),
            GUEST_IO_CHUNK_BYTES
        );
        assert_eq!(
            bounded_chunk_len(GUEST_IO_CHUNK_BYTES + 1, GUEST_IO_CHUNK_BYTES),
            GUEST_IO_CHUNK_BYTES
        );
        assert_eq!(
            bounded_chunk_len(GUEST_IO_CHUNK_BYTES, GUEST_IO_CHUNK_BYTES),
            GUEST_IO_CHUNK_BYTES
        );
        assert_eq!(bounded_chunk_len(17, GUEST_IO_CHUNK_BYTES), 17);
        assert_eq!(bounded_chunk_len(0, GUEST_IO_CHUNK_BYTES), 0);
    }

    #[test]
    fn child_stdin_consumer_hands_the_channel_one_chunk_per_poll() {
        let engine = async_engine();
        let mut store = wasmtime::Store::new(&engine, ());
        let (writer, reader) = crate::byte_channel();
        let guest = long_guest_write();
        let total = guest.len();

        let chunks = block_on(store.run_concurrent(async move |accessor| {
            accessor.with(|mut access| {
                let stream = StreamReader::new(&mut access, guest.clone())
                    .expect("a host stream over the guest's bytes");
                stream
                    .pipe(&mut access, ChannelStreamConsumer::detached(writer))
                    .expect("the consumer takes the stream");
            });
            chunks_until(&reader, total).await
        }))
        .expect("the concurrent run completes");

        assert_arrived_in_bounded_chunks(&chunks, &long_guest_write());
    }

    fn assert_one_write_took_everything(left_at_completed: &Mutex<Vec<usize>>) {
        assert_eq!(
            *left_at_completed.lock(),
            [0],
            "one write ends once, with nothing of it left unread"
        );
    }

    #[test]
    fn child_stdin_consumer_takes_the_whole_write_in_one_operation() {
        let engine = async_engine();
        let mut store = wasmtime::Store::new(&engine, ());
        let (writer, reader) = crate::byte_channel();
        let guest = long_guest_write();
        let total = guest.len();
        let left_at_completed = Arc::new(Mutex::new(Vec::new()));
        let probe = ShortWriteProbe {
            inner: ChannelStreamConsumer::detached(writer),
            left_at_completed: left_at_completed.clone(),
        };

        let chunks = block_on(store.run_concurrent(async move |accessor| {
            accessor.with(|mut access| {
                let stream = StreamReader::new(&mut access, guest.clone())
                    .expect("a host stream over the guest's bytes");
                stream
                    .pipe(&mut access, probe)
                    .expect("the consumer takes the stream");
            });
            chunks_until(&reader, total).await
        }))
        .expect("the concurrent run completes");

        assert_one_write_took_everything(&left_at_completed);
        assert_arrived_in_bounded_chunks(&chunks, &long_guest_write());
    }

    #[test]
    fn stdout_consumer_takes_the_whole_write_in_one_operation() {
        let engine = async_engine();
        let (stdout_tx, stdout_rx) = crate::byte_channel();
        let (stderr_tx, _stderr_rx) = crate::byte_channel();
        let (_stdin_tx, stdin_rx) = crate::byte_channel();
        let data: TestStoreData = store_data_routed(
            ProcessAuthority::empty(),
            crate::ComponentOutputMode::Child {
                stdin_rx,
                stdout_tx,
                stderr_tx,
            },
            |_| {},
        );
        let mut store = wasmtime::Store::new(&engine, data);
        let guest = long_guest_write();
        let total = guest.len();
        let (result_tx, _result_rx) = oneshot::channel();
        let left_at_completed = Arc::new(Mutex::new(Vec::new()));
        let probe = ShortWriteProbe {
            inner: SerialStreamConsumer::new(
                |data: &mut TestStoreData| data,
                result_tx,
                OutputStreamKind::Stdout,
            ),
            left_at_completed: left_at_completed.clone(),
        };

        let chunks = block_on(store.run_concurrent(async move |accessor| {
            accessor.with(|mut access| {
                let stream = StreamReader::new(&mut access, guest.clone())
                    .expect("a host stream over the guest's bytes");
                stream
                    .pipe(&mut access, probe)
                    .expect("the consumer takes the stream");
            });
            chunks_until(&stdout_rx, total).await
        }))
        .expect("the concurrent run completes");

        assert_one_write_took_everything(&left_at_completed);
        assert_arrived_in_bounded_chunks(&chunks, &long_guest_write());
    }

    #[test]
    fn stdout_consumer_hands_a_child_pipe_one_chunk_per_poll() {
        let engine = async_engine();
        let (stdout_tx, stdout_rx) = crate::byte_channel();
        let (stderr_tx, _stderr_rx) = crate::byte_channel();
        let (_stdin_tx, stdin_rx) = crate::byte_channel();
        let data: TestStoreData = store_data_routed(
            ProcessAuthority::empty(),
            crate::ComponentOutputMode::Child {
                stdin_rx,
                stdout_tx,
                stderr_tx,
            },
            |_| {},
        );
        let mut store = wasmtime::Store::new(&engine, data);
        let guest = long_guest_write();
        let total = guest.len();
        let (result_tx, _result_rx) = oneshot::channel();

        let chunks = block_on(store.run_concurrent(async move |accessor| {
            accessor.with(|mut access| {
                let stream = StreamReader::new(&mut access, guest.clone())
                    .expect("a host stream over the guest's bytes");
                let consumer = SerialStreamConsumer::new(
                    |data: &mut TestStoreData| data,
                    result_tx,
                    OutputStreamKind::Stdout,
                );
                stream
                    .pipe(&mut access, consumer)
                    .expect("the consumer takes the stream");
            });
            chunks_until(&stdout_rx, total).await
        }))
        .expect("the concurrent run completes");

        assert_arrived_in_bounded_chunks(&chunks, &long_guest_write());
    }

    #[test]
    fn child_stdin_consumer_reports_error_when_child_closes_stdin_early() {
        let engine = async_engine();
        let mut store = wasmtime::Store::new(&engine, ());
        let (writer, reader) = crate::byte_channel();
        // Child closes stdin before any bytes are written.
        drop(reader);
        let (tx, rx) = oneshot::channel();

        let completion = block_on(store.run_concurrent(async move |accessor| {
            accessor.with(|mut access| {
                let stream = StreamReader::new(&mut access, b"hello\n".to_vec())
                    .expect("a host stream over stdin bytes");
                stream
                    .pipe(&mut access, ChannelStreamConsumer::new(writer, tx))
                    .expect("the consumer takes the stream");
            });
            rx.await.expect("completion sent")
        }))
        .expect("the concurrent run completes");

        assert_eq!(
            completion,
            Err(()),
            "closing stdin before delivery must complete with Err(())"
        );
    }

    #[test]
    fn child_stdin_consumer_reports_error_when_child_closes_mid_write() {
        let engine = async_engine();
        let mut store = wasmtime::Store::new(&engine, ());
        let (writer, reader) = crate::byte_channel();
        // Fill the channel and free one slot so the consumer accepts the first
        // chunk of `long_guest_write()` and parks on backpressure for the rest.
        let mut prefilled = 0usize;
        while matches!(
            writer.try_write(Bytes::from_static(b"fill")),
            crate::TryWrite::Written
        ) {
            prefilled += 1;
        }
        assert!(prefilled > 0);
        let drained = block_on(reader.read_limit(4)).expect("prefilled bytes drain");
        assert_eq!(drained.as_ref(), b"fill");

        let guest = long_guest_write();
        let (tx, rx) = oneshot::channel();

        let completion = block_on(store.run_concurrent(async move |accessor| {
            accessor.with(|mut access| {
                let stream = StreamReader::new(&mut access, guest)
                    .expect("a host stream over multi-chunk stdin bytes");
                stream
                    .pipe(&mut access, ChannelStreamConsumer::new(writer, tx))
                    .expect("the consumer takes the stream");
            });
            // Close stdin while the consumer is parked with remaining chunks.
            drop(reader);
            rx.await.expect("completion sent")
        }))
        .expect("the concurrent run completes");

        assert_eq!(
            completion,
            Err(()),
            "closing stdin mid-write must report undelivered bytes as Err(())"
        );
    }

    #[test]
    fn child_stdin_consumer_reports_error_when_dropped_with_pending_chunk() {
        let engine = async_engine();
        let mut store = wasmtime::Store::new(&engine, ());
        let (writer, _reader) = crate::byte_channel();
        // Fill the channel to capacity so the consumer parks with `pending = Some(..)`.
        while matches!(
            writer.try_write(Bytes::from_static(b"fill")),
            crate::TryWrite::Written
        ) {}
        let (tx, mut rx) = oneshot::channel();

        {
            let run = store.run_concurrent(async move |accessor| {
                accessor.with(|mut access| {
                    let stream = StreamReader::new(&mut access, b"blocked".to_vec())
                        .expect("a host stream over stdin bytes");
                    stream
                        .pipe(&mut access, ChannelStreamConsumer::new(writer, tx))
                        .expect("the consumer takes the stream");
                });
                futures_lite::future::pending::<()>().await;
            });
            let mut run = core::pin::pin!(run);
            assert!(
                block_on(futures_lite::future::poll_once(&mut run)).is_none(),
                "consumer parks while channel is full"
            );
            assert_eq!(
                rx.try_recv().expect("channel still open"),
                None,
                "completion stays pending while parked"
            );
        }
        // Dropping the store drops the parked consumer with its undelivered chunk.
        drop(store);
        assert_eq!(
            rx.try_recv().expect("completion sent on drop"),
            Some(Err(())),
            "dropping a consumer with an undelivered pending chunk must report Err(())"
        );
    }

    #[test]
    fn child_stdin_consumer_reports_ok_when_all_bytes_delivered() {
        let engine = async_engine();
        let mut store = wasmtime::Store::new(&engine, ());
        let (writer, reader) = crate::byte_channel();
        let payload = "中文\n日本語\n한국어\n".as_bytes().to_vec();
        let total = payload.len();
        let (tx, rx) = oneshot::channel();

        let (chunks, completion) = block_on(store.run_concurrent(async move |accessor| {
            accessor.with(|mut access| {
                let stream = StreamReader::new(&mut access, payload)
                    .expect("a host stream over stdin bytes");
                stream
                    .pipe(&mut access, ChannelStreamConsumer::new(writer, tx))
                    .expect("the consumer takes the stream");
            });
            let chunks = chunks_until(&reader, total).await;
            let completion = rx.await.expect("completion sent");
            (chunks, completion)
        }))
        .expect("the concurrent run completes");

        assert_eq!(completion, Ok(()));
        let received: Vec<u8> = chunks
            .iter()
            .flat_map(|chunk| chunk.iter().copied())
            .collect();
        assert_eq!(received, "中文\n日本語\n한국어\n".as_bytes());
    }

    #[test]
    fn channel_stream_producer_cancelled_read_does_not_complete_future_and_stays_readable() {
        /// Exercises a cancelled read (`finish = true`) on a live
        /// `ChannelStreamProducer`, then writes CJK bytes and drains to EOF.
        struct CancelThenDrainProducer {
            inner: ChannelStreamProducer,
            writer: Option<crate::ByteWriter>,
            completion_rx: oneshot::Receiver<()>,
            phase: u8,
        }

        impl<T: 'static> StreamProducer<T> for CancelThenDrainProducer {
            type Item = u8;
            type Buffer = BytesStreamBuffer;

            fn poll_produce(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                mut store: wasmtime::StoreContextMut<'_, T>,
                mut destination: Destination<'_, Self::Item, Self::Buffer>,
                finish: bool,
            ) -> Poll<Result<StreamResult>> {
                let this = &mut *self;
                if this.phase == 0 {
                    // Empty channel: read parks (`Pending`).
                    assert!(matches!(
                        Pin::new(&mut this.inner).poll_produce(
                            cx,
                            store.as_context_mut(),
                            destination.reborrow(),
                            false,
                        ),
                        Poll::Pending
                    ));
                    // Reader cancels the pending read (`finish = true`).
                    assert!(matches!(
                        Pin::new(&mut this.inner).poll_produce(
                            cx,
                            store.as_context_mut(),
                            destination.reborrow(),
                            true,
                        ),
                        Poll::Ready(Ok(StreamResult::Cancelled))
                    ));
                    // Completion future MUST NOT have resolved on a cancelled read.
                    assert_eq!(
                        this.completion_rx
                            .try_recv()
                            .expect("completion sender stays alive after cancelled read"),
                        None,
                        "cancelling a read must not resolve the stream completion future"
                    );
                    // Now deliver bytes into the still-open stream.
                    assert!(matches!(
                        this.writer
                            .as_ref()
                            .expect("writer still open")
                            .try_write(Bytes::from_static("中文\n日本語\n한국어".as_bytes())),
                        crate::TryWrite::Written
                    ));
                    this.phase = 1;
                }
                if this.phase == 1 {
                    let polled = Pin::new(&mut this.inner).poll_produce(
                        cx,
                        store.as_context_mut(),
                        destination.reborrow(),
                        finish,
                    );
                    assert!(matches!(polled, Poll::Ready(Ok(StreamResult::Completed))));
                    assert_eq!(
                        this.completion_rx
                            .try_recv()
                            .expect("completion sender stays alive before EOF"),
                        None,
                        "completion future must stay pending until EOF"
                    );
                    // Close writer so the next poll observes true EOF.
                    this.writer = None;
                    this.phase = 2;
                    return polled;
                }
                let polled = Pin::new(&mut this.inner).poll_produce(cx, store, destination, finish);
                assert!(matches!(polled, Poll::Ready(Ok(StreamResult::Dropped))));
                assert_eq!(
                    this.completion_rx
                        .try_recv()
                        .expect("completion sent at EOF"),
                    Some(()),
                    "completion future resolves at EOF"
                );
                polled
            }
        }

        struct CollectConsumer {
            collected: Arc<Mutex<Vec<u8>>>,
            done: Option<oneshot::Sender<()>>,
        }

        impl Drop for CollectConsumer {
            fn drop(&mut self) {
                if let Some(done) = self.done.take() {
                    let _ = done.send(());
                }
            }
        }

        impl<T: 'static> StreamConsumer<T> for CollectConsumer {
            type Item = u8;

            fn poll_consume(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                mut store: wasmtime::StoreContextMut<'_, T>,
                mut source: Source<'_, u8>,
                _: bool,
            ) -> Poll<Result<StreamResult>> {
                let bytes = read_bounded_chunk(&mut source, &mut store, GUEST_IO_CHUNK_BYTES)?;
                self.collected.lock().extend_from_slice(&bytes);
                Poll::Ready(Ok(StreamResult::Completed))
            }
        }

        let engine = async_engine();
        let mut store = wasmtime::Store::new(&engine, ());
        let (writer, reader) = crate::byte_channel();
        let (tx, rx) = oneshot::channel();
        let (done_tx, done_rx) = oneshot::channel();
        let collected = Arc::new(Mutex::new(Vec::new()));
        let producer = CancelThenDrainProducer {
            inner: ChannelStreamProducer::new_with_completion(reader, tx),
            writer: Some(writer),
            completion_rx: rx,
            phase: 0,
        };

        let sink = collected.clone();
        block_on(store.run_concurrent(async move |accessor| {
            accessor.with(|mut access| {
                let stream = StreamReader::new(&mut access, producer)
                    .expect("stream over ChannelStreamProducer");
                stream
                    .pipe(
                        &mut access,
                        CollectConsumer {
                            collected: sink,
                            done: Some(done_tx),
                        },
                    )
                    .expect("pipe stream to collector");
            });
            done_rx.await.expect("collector reached EOF");
        }))
        .expect("concurrent stream run completes");

        assert_eq!(
            *collected.lock(),
            "中文\n日本語\n한국어".as_bytes(),
            "stream continues delivering bytes after a cancelled read"
        );
    }

    #[test]
    fn channel_stream_producer_drop_after_cancelled_read_completes_future() {
        struct CancelThenDropProducer {
            inner: Option<ChannelStreamProducer>,
            completion_rx: oneshot::Receiver<()>,
            ran: Option<oneshot::Sender<()>>,
        }

        impl<T: 'static> StreamProducer<T> for CancelThenDropProducer {
            type Item = u8;
            type Buffer = BytesStreamBuffer;

            fn poll_produce(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                mut store: wasmtime::StoreContextMut<'_, T>,
                mut destination: Destination<'_, Self::Item, Self::Buffer>,
                _: bool,
            ) -> Poll<Result<StreamResult>> {
                let this = &mut *self;
                let producer = this.inner.as_mut().expect("producer present");
                assert!(matches!(
                    Pin::new(&mut *producer).poll_produce(
                        cx,
                        store.as_context_mut(),
                        destination.reborrow(),
                        true,
                    ),
                    Poll::Ready(Ok(StreamResult::Cancelled))
                ));
                assert_eq!(
                    this.completion_rx
                        .try_recv()
                        .expect("sender still alive after cancel"),
                    None
                );
                // Dropping the stream producer resolves the completion future.
                this.inner = None;
                assert_eq!(
                    this.completion_rx
                        .try_recv()
                        .expect("completion sent on producer drop"),
                    Some(())
                );
                if let Some(ran) = this.ran.take() {
                    let _ = ran.send(());
                }
                Poll::Ready(Ok(StreamResult::Dropped))
            }
        }

        let engine = async_engine();
        let mut store = wasmtime::Store::new(&engine, ());
        let (_writer, reader) = crate::byte_channel();
        let (tx, rx) = oneshot::channel();
        let (ran_tx, ran_rx) = oneshot::channel();
        let producer = CancelThenDropProducer {
            inner: Some(ChannelStreamProducer::new_with_completion(reader, tx)),
            completion_rx: rx,
            ran: Some(ran_tx),
        };

        block_on(store.run_concurrent(async move |accessor| {
            accessor.with(|mut access| {
                let stream = StreamReader::new(&mut access, producer)
                    .expect("stream over ChannelStreamProducer");
                stream
                    .pipe(
                        &mut access,
                        ChannelStreamConsumer::detached(crate::byte_channel().0),
                    )
                    .expect("pipe stream");
            });
            ran_rx.await.expect("producer poll_produce executed");
        }))
        .expect("concurrent run completes");
    }
}

#[cfg(test)]
mod direct_output_tests {
    use super::*;
    use crate::wasmtime_adapter::component_host::service::test_store;
    use core::sync::atomic::Ordering;
    use std::sync::Arc;

    use super::test_source::{Reads, TrackedBuffer};

    #[test]
    fn local_output_consumes_source_without_moving_bytes() {
        for bytes in [
            b"".as_slice(),
            "first\n中文\n日本語\n한국어\ntail".as_bytes(),
        ] {
            let reads = Arc::new(Reads::default());
            let mut config = wasmtime::Config::new();
            config
                .wasm_component_model(true)
                .wasm_component_model_async(true);
            let engine = wasmtime::Engine::new(&config).expect("stream engine");
            let mut store = wasmtime::Store::new(&engine, test_store::store_data_with(|_| {}));
            let (tx, rx) = oneshot::channel();
            let consumer = SerialStreamConsumer::new(|state| state, tx, OutputStreamKind::Stdout);
            let source = TrackedBuffer {
                bytes,
                reads: reads.clone(),
            };
            futures_lite::future::block_on(store.run_concurrent(async |accessor| {
                accessor
                    .with(|mut store| StreamReader::new(&mut store, source)?.pipe(store, consumer))
                    .expect("connect stream");
                rx.await
                    .expect("completion sent")
                    .expect("output completed");
            }))
            .expect("stream event loop");
            assert_eq!(reads.skipped.load(Ordering::Relaxed), bytes.len());
            assert_eq!(reads.moved.load(Ordering::Relaxed), 0);
        }
    }

    /// Supplies a real stream source to the consumer's cancellation poll,
    /// then closes the surrounding test stream without consuming its bytes.
    struct CancelAtPoll<C>(C);

    impl<T: 'static, C: StreamConsumer<T, Item = u8> + Unpin> StreamConsumer<T> for CancelAtPoll<C> {
        type Item = u8;

        fn poll_consume(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            store: wasmtime::StoreContextMut<'_, T>,
            source: Source<'_, u8>,
            _: bool,
        ) -> Poll<Result<StreamResult>> {
            assert!(matches!(
                Pin::new(&mut self.get_mut().0).poll_consume(cx, store, source, true),
                Poll::Ready(Ok(StreamResult::Cancelled))
            ));
            Poll::Ready(Ok(StreamResult::Dropped))
        }
    }

    #[test]
    fn cancelled_local_output_leaves_the_source_unconsumed() {
        let reads = Arc::new(Reads::default());
        let mut config = wasmtime::Config::new();
        config
            .wasm_component_model(true)
            .wasm_component_model_async(true);
        let engine = wasmtime::Engine::new(&config).expect("stream engine");
        let mut store = wasmtime::Store::new(&engine, test_store::store_data_with(|_| {}));
        let (tx, rx) = oneshot::channel();
        let consumer = SerialStreamConsumer::new(|state| state, tx, OutputStreamKind::Stdout);
        let source = TrackedBuffer {
            bytes: "中文\n日本語\n한국어".as_bytes(),
            reads: reads.clone(),
        };
        futures_lite::future::block_on(store.run_concurrent(async |accessor| {
            accessor
                .with(|mut store| {
                    StreamReader::new(&mut store, source)?.pipe(store, CancelAtPoll(consumer))
                })
                .expect("connect stream");
            rx.await
                .expect("completion sent")
                .expect("output completed");
        }))
        .expect("stream event loop");
        assert_eq!(reads.skipped.load(Ordering::Relaxed), 0);
        assert_eq!(reads.moved.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn busy_output_keeps_bytes_in_source_until_the_port_is_released() {
        use crate::DebugSerialAccess;
        use helios_hal::serial::ByteSerial;
        use std::sync::{Mutex, mpsc};
        use std::time::Duration;

        struct HeldPort {
            entered: mpsc::Sender<()>,
            release: Mutex<mpsc::Receiver<()>>,
        }

        impl ByteSerial for HeldPort {
            fn try_read_byte(&self) -> Option<u8> {
                None
            }
            fn write_bytes(&self, _: &[u8]) {
                self.entered.send(()).expect("announce occupied port");
                self.release
                    .lock()
                    .expect("release channel")
                    .recv_timeout(Duration::from_secs(5))
                    .expect("test releases the occupied port");
            }
            fn enable_receive_interrupt(&self) {}
            fn disable_receive_interrupt(&self) {}
        }

        let bytes = "中文\n日本語\n한국어\ntail".as_bytes();
        let reads = Arc::new(Reads::default());
        let mut config = wasmtime::Config::new();
        config
            .wasm_component_model(true)
            .wasm_component_model_async(true);
        let engine = wasmtime::Engine::new(&config).expect("stream engine");
        let mut store = wasmtime::Store::new(&engine, test_store::store_data_with(|_| {}));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let owner = std::thread::spawn(move || {
            let port = HeldPort {
                entered: entered_tx,
                release: Mutex::new(release_rx),
            };
            assert!(test_store::DiscardPort::console().try_write(&port, b"occupied"));
        });
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("port became occupied");
        let (tx, rx) = oneshot::channel();
        let consumer = SerialStreamConsumer::new(|state| state, tx, OutputStreamKind::Stdout);
        let source = TrackedBuffer {
            bytes,
            reads: reads.clone(),
        };
        let run = store.run_concurrent(async |accessor| {
            accessor
                .with(|mut store| StreamReader::new(&mut store, source)?.pipe(store, consumer))
                .expect("connect stream");
            rx.await
                .expect("completion sent")
                .expect("output completed");
        });
        let mut run = core::pin::pin!(run);
        assert!(
            futures_lite::future::block_on(futures_lite::future::poll_once(&mut run)).is_none()
        );
        assert_eq!(reads.skipped.load(Ordering::Relaxed), 0);
        assert_eq!(reads.moved.load(Ordering::Relaxed), 0);
        release_tx.send(()).expect("release port");
        futures_lite::future::block_on(run).expect("stream event loop");
        owner.join().expect("port owner completed");
        assert_eq!(reads.skipped.load(Ordering::Relaxed), bytes.len());
        assert_eq!(reads.moved.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn child_pipe_consumers_consume_source_without_moving_bytes() {
        let payload = "first\n中文\n日本語\n한국어\ntail".as_bytes();
        let reads = Arc::new(Reads::default());
        let mut config = wasmtime::Config::new();
        config
            .wasm_component_model(true)
            .wasm_component_model_async(true);
        let engine = wasmtime::Engine::new(&config).expect("stream engine");
        let (writer, reader) = crate::byte_channel();
        let (tx, rx) = oneshot::channel();
        let mut store = wasmtime::Store::new(&engine, test_store::store_data_with(|_| {}));
        let source = TrackedBuffer {
            bytes: payload,
            reads: reads.clone(),
        };
        futures_lite::future::block_on(store.run_concurrent(async |accessor| {
            accessor
                .with(|mut store| {
                    StreamReader::new(&mut store, source)?
                        .pipe(store, ChannelStreamConsumer::new(writer, tx))
                })
                .expect("connect stream");
            rx.await
                .expect("completion sent")
                .expect("delivery completed");
        }))
        .expect("stream event loop");
        assert_eq!(reads.skipped.load(Ordering::Relaxed), payload.len());
        assert_eq!(reads.moved.load(Ordering::Relaxed), 0);
        let mut out = alloc::vec![0u8; payload.len()];
        assert_eq!(
            reader.try_read_into(&mut out),
            crate::TryReadInto::Ready(payload.len())
        );
        assert_eq!(out.as_slice(), payload);
    }
}

#[cfg(test)]
mod file_stdio_tests {
    use super::*;
    use crate::ProcessAuthority;
    use crate::wasmtime_adapter::component_host::service::test_store::{
        TestStoreData, store_data_routed,
    };
    use futures_lite::future::block_on;

    fn async_engine() -> wasmtime::Engine {
        let mut config = wasmtime::Config::new();
        config.wasm_component_model(true);
        config.wasm_component_model_async(true);
        wasmtime::Engine::new(&config).expect("an engine with the component model async enabled")
    }

    fn long_guest_write() -> Vec<u8> {
        (0..3 * GUEST_IO_CHUNK_BYTES + 17)
            .map(|index| (index % 251) as u8)
            .collect()
    }

    struct CaptureCliFuture {
        tx: Option<oneshot::Sender<core::result::Result<(), cli_types::ErrorCode>>>,
    }

    impl<T: 'static> FutureConsumer<T> for CaptureCliFuture {
        type Item = core::result::Result<(), cli_types::ErrorCode>;

        fn poll_consume(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            mut store: wasmtime::StoreContextMut<'_, T>,
            mut source: Source<'_, Self::Item>,
            _: bool,
        ) -> Poll<Result<()>> {
            let mut item = None;
            source.read(&mut store, &mut item)?;
            if let Some(value) = item
                && let Some(tx) = self.tx.take()
            {
                let _ = tx.send(value);
            }
            Poll::Ready(Ok(()))
        }
    }

    struct CollectBytesConsumer {
        max_bytes: Option<usize>,
        collected: Vec<u8>,
        done: Option<oneshot::Sender<Vec<u8>>>,
    }

    impl Drop for CollectBytesConsumer {
        fn drop(&mut self) {
            if let Some(tx) = self.done.take() {
                let _ = tx.send(core::mem::take(&mut self.collected));
            }
        }
    }

    impl<T: 'static> StreamConsumer<T> for CollectBytesConsumer {
        type Item = u8;

        fn poll_consume(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            mut store: wasmtime::StoreContextMut<'_, T>,
            mut source: Source<'_, Self::Item>,
            _: bool,
        ) -> Poll<Result<StreamResult>> {
            let remaining = source.remaining(&mut store)?;
            let take = match self.max_bytes {
                Some(limit) => remaining.min(limit.saturating_sub(self.collected.len())),
                None => remaining,
            };
            if take != 0 {
                let mut chunk = Vec::with_capacity(take);
                source.read(&mut store, &mut chunk)?;
                self.collected.extend_from_slice(&chunk);
            }
            if let Some(limit) = self.max_bytes
                && self.collected.len() >= limit
            {
                if let Some(tx) = self.done.take() {
                    let _ = tx.send(core::mem::take(&mut self.collected));
                }
                return Poll::Ready(Ok(StreamResult::Dropped));
            }
            Poll::Ready(Ok(StreamResult::Completed))
        }
    }

    fn open_test_file(
        store: &TestStoreData,
        path: &str,
        initial: Option<&[u8]>,
        flags: FsDescriptorFlags,
    ) -> helios_unix::OpenFile<FsDescriptor> {
        let payer = crate::StoragePayer::for_test();
        let namespace = store.filesystem().clone();
        if let Some(bytes) = initial {
            block_on(super::super::write_program_file(
                &namespace, path, bytes, 1, &payer,
            ))
            .expect("seed test file");
        }
        let root = FsDescriptor {
            path: alloc::string::String::from("/"),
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
        let open_flags = if initial.is_some() {
            fs_types::OpenFlags::empty()
        } else {
            fs_types::OpenFlags::CREATE
        };
        let rel = path.strip_prefix('/').unwrap_or(path);
        let descriptor = block_on(super::super::open_at(
            &namespace,
            root.grant().expect("root grant"),
            fs_types::PathFlags::empty(),
            rel,
            open_flags,
            flags,
            2,
            &payer,
        ))
        .expect("open test file");
        helios_unix::OpenFile::new(descriptor)
    }

    fn read_test_file(store: &TestStoreData, path: &str) -> Vec<u8> {
        let namespace = store.filesystem().clone();
        let resolved = namespace.resolve(path).expect("resolve test file");
        block_on(super::super::read_resolved(&resolved, 0, 1024 * 1024))
            .expect("read test file")
            .to_vec()
    }

    fn file_output_route(
        open: helios_unix::OpenFile<FsDescriptor>,
        append: bool,
    ) -> crate::ComponentOutputRoute {
        let description = helios_unix::OpenDescription::new();
        if append {
            description.set_fdflags(helios_unix::FDFLAG_APPEND);
        }
        crate::ComponentOutputRoute::File(crate::ComponentFileOutput::new(open, description))
    }

    fn cli_write_stream(
        store: &mut wasmtime::Store<TestStoreData>,
        stream_kind: OutputStreamKind,
        payload: Vec<u8>,
    ) -> core::result::Result<(), cli_types::ErrorCode> {
        block_on(store.run_concurrent(async move |accessor| {
            let (tx, rx) = oneshot::channel();
            let data = accessor
                .with(|mut access| StreamReader::new(&mut access, payload))
                .expect("create payload stream");
            let future = accessor
                .with(|access| match stream_kind {
                    OutputStreamKind::Stdout => {
                        <HasSelf<TestStoreData> as wasi::cli::stdout::HostWithStore<
                            TestStoreData,
                        >>::write_via_stream(access, data)
                    }
                    OutputStreamKind::Stderr => {
                        <HasSelf<TestStoreData> as wasi::cli::stderr::HostWithStore<
                            TestStoreData,
                        >>::write_via_stream(access, data)
                    }
                })
                .expect("start cli write-via-stream");
            accessor
                .with(|mut access| future.pipe(&mut access, CaptureCliFuture { tx: Some(tx) }))
                .expect("pipe cli write future");
            rx.await.expect("cli write future resolved")
        }))
        .expect("concurrent cli write")
    }

    #[test]
    fn component_stdin_from_file_reads_respects_and_advances_shared_offset() {
        let engine = async_engine();
        let seed = store_data_routed(
            ProcessAuthority::empty(),
            crate::ComponentOutputMode::Serial,
            |_| {},
        );
        let payload = "prefix:中文-日本語-한국어:tail".as_bytes();
        let open = open_test_file(&seed, "/in.txt", Some(payload), FsDescriptorFlags::READ);
        let prefix_len = b"prefix:".len() as u64;
        block_on(open.lock_position()).set(prefix_len);
        let namespace = seed.filesystem().clone();

        let mut data = store_data_routed(
            ProcessAuthority::empty(),
            crate::ComponentOutputMode::RoutedChild {
                stdin: crate::ComponentInputRoute::File(open.clone()),
                stdout: crate::ComponentOutputRoute::Discard,
                stderr: crate::ComponentOutputRoute::Discard,
            },
            |_| {},
        );
        *data.filesystem_mut() = namespace;

        let mut store = wasmtime::Store::new(&engine, data);

        // Partial read of 6 bytes (one bounded chunk) leaves the shared offset
        // at `prefix_len + 6`.
        let held = super::super::read_stream_target(
            store.data().filesystem(),
            open.node().grant().expect("readable file"),
        )
        .expect("resolve read target");
        let (partial, partial_status) = block_on(store.run_concurrent(async |accessor| {
            let (bytes_tx, bytes_rx) = oneshot::channel();
            let (status_tx, status_rx) = oneshot::channel();
            accessor
                .with(|mut access| -> Result<()> {
                    let stream = StreamReader::new(
                        &mut access,
                        super::super::file_stdio_read_producer(open.clone(), held, 6, status_tx),
                    )?;
                    stream.pipe(
                        &mut access,
                        CollectBytesConsumer {
                            max_bytes: Some(6),
                            collected: Vec::new(),
                            done: Some(bytes_tx),
                        },
                    )
                })
                .expect("start partial file stdin read");
            let bytes = bytes_rx.await.expect("partial bytes");
            let status = status_rx.await.expect("partial status");
            (bytes, status)
        }))
        .expect("partial concurrent run");
        partial_status.expect("partial read succeeds");
        assert_eq!(
            partial,
            &payload[prefix_len as usize..prefix_len as usize + 6]
        );
        assert_eq!(block_on(open.lock_position()).get(), prefix_len + 6);

        // Reading the rest through `wasi:cli/stdin.read-via-stream` resumes at
        // the updated shared offset and advances it to EOF.
        let (rest, outcome) = block_on(store.run_concurrent(async |accessor| {
            let (bytes_tx, bytes_rx) = oneshot::channel();
            let (status_tx, status_rx) = oneshot::channel();
            let (stream, future) = accessor
                .with(|access| {
                    <HasSelf<TestStoreData> as wasi::cli::stdin::HostWithStore<
                        TestStoreData,
                    >>::read_via_stream(access)
                })
                .expect("start cli stdin read-via-stream");
            accessor
                .with(|mut access| -> Result<()> {
                    stream.pipe(
                        &mut access,
                        CollectBytesConsumer {
                            max_bytes: None,
                            collected: Vec::new(),
                            done: Some(bytes_tx),
                        },
                    )?;
                    future.pipe(
                        &mut access,
                        CaptureCliFuture {
                            tx: Some(status_tx),
                        },
                    )
                })
                .expect("pipe cli stdin stream and future");
            let bytes = bytes_rx.await.expect("stdin bytes");
            let status = status_rx.await.expect("stdin status");
            (bytes, status)
        }))
        .expect("stdin concurrent run");
        outcome.expect("stdin stream succeeds");
        assert_eq!(rest, &payload[prefix_len as usize + 6..]);
        assert_eq!(block_on(open.lock_position()).get(), payload.len() as u64);
    }

    #[test]
    fn component_stdin_from_write_only_file_fails_without_reading_or_advancing_offset() {
        let engine = async_engine();
        let mut data = store_data_routed(
            ProcessAuthority::empty(),
            crate::ComponentOutputMode::Serial,
            |_| {},
        );
        let open = open_test_file(&data, "/wo.txt", Some(b"secret"), FsDescriptorFlags::WRITE);
        block_on(open.lock_position()).set(2);
        let namespace = data.filesystem().clone();
        data = store_data_routed(
            ProcessAuthority::empty(),
            crate::ComponentOutputMode::RoutedChild {
                stdin: crate::ComponentInputRoute::File(open.clone()),
                stdout: crate::ComponentOutputRoute::Discard,
                stderr: crate::ComponentOutputRoute::Discard,
            },
            |_| {},
        );
        *data.filesystem_mut() = namespace;

        let mut store = wasmtime::Store::new(&engine, data);
        let (bytes, outcome) = block_on(store.run_concurrent(async |accessor| {
            let (bytes_tx, bytes_rx) = oneshot::channel();
            let (status_tx, status_rx) = oneshot::channel();
            let (stream, future) = accessor
                .with(|access| {
                    <HasSelf<TestStoreData> as wasi::cli::stdin::HostWithStore<
                        TestStoreData,
                    >>::read_via_stream(access)
                })
                .expect("start cli stdin read-via-stream");
            accessor
                .with(|mut access| -> Result<()> {
                    stream.pipe(
                        &mut access,
                        CollectBytesConsumer {
                            max_bytes: None,
                            collected: Vec::new(),
                            done: Some(bytes_tx),
                        },
                    )?;
                    future.pipe(
                        &mut access,
                        CaptureCliFuture {
                            tx: Some(status_tx),
                        },
                    )
                })
                .expect("pipe cli stdin stream and future");
            let bytes = bytes_rx.await.expect("stdin bytes");
            let status = status_rx.await.expect("stdin status");
            (bytes, status)
        }))
        .expect("concurrent run");
        assert!(bytes.is_empty());
        assert_eq!(outcome, Err(cli_types::ErrorCode::Io));
        assert_eq!(block_on(open.lock_position()).get(), 2);
    }

    #[test]
    fn component_stdout_to_file_writes_respects_and_advances_shared_offset() {
        let engine = async_engine();
        let seed = store_data_routed(
            ProcessAuthority::empty(),
            crate::ComponentOutputMode::Serial,
            |_| {},
        );
        let open = open_test_file(
            &seed,
            "/out.txt",
            Some(b"0123456789"),
            FsDescriptorFlags::WRITE,
        );
        block_on(open.lock_position()).set(4);
        let namespace = seed.filesystem().clone();
        let mut data = store_data_routed(
            ProcessAuthority::empty(),
            crate::ComponentOutputMode::RoutedChild {
                stdin: crate::ComponentInputRoute::Closed,
                stdout: file_output_route(open.clone(), false),
                stderr: crate::ComponentOutputRoute::Discard,
            },
            |_| {},
        );
        *data.filesystem_mut() = namespace;

        let mut store = wasmtime::Store::new(&engine, data);
        cli_write_stream(&mut store, OutputStreamKind::Stdout, b"AB".to_vec())
            .expect("first stdout write succeeds");
        assert_eq!(block_on(open.lock_position()).get(), 6);
        cli_write_stream(&mut store, OutputStreamKind::Stdout, b"CD".to_vec())
            .expect("second stdout write succeeds");
        assert_eq!(block_on(open.lock_position()).get(), 8);
        assert_eq!(read_test_file(store.data(), "/out.txt"), b"0123ABCD89");
    }

    #[test]
    fn component_stdout_to_file_multi_chunk_write_lands_all_bytes_in_order() {
        let engine = async_engine();
        let seed = store_data_routed(
            ProcessAuthority::empty(),
            crate::ComponentOutputMode::Serial,
            |_| {},
        );
        let open = open_test_file(&seed, "/big.txt", None, FsDescriptorFlags::WRITE);
        let namespace = seed.filesystem().clone();
        let mut data = store_data_routed(
            ProcessAuthority::empty(),
            crate::ComponentOutputMode::RoutedChild {
                stdin: crate::ComponentInputRoute::Closed,
                stdout: file_output_route(open.clone(), false),
                stderr: crate::ComponentOutputRoute::Discard,
            },
            |_| {},
        );
        *data.filesystem_mut() = namespace;

        let payload = long_guest_write();
        let mut store = wasmtime::Store::new(&engine, data);
        cli_write_stream(&mut store, OutputStreamKind::Stdout, payload.clone())
            .expect("multi-chunk stdout write succeeds");
        assert_eq!(block_on(open.lock_position()).get(), payload.len() as u64);
        assert_eq!(read_test_file(store.data(), "/big.txt"), payload);
    }

    #[test]
    fn component_stdout_append_to_file_appends_at_eof_and_updates_shared_offset() {
        let engine = async_engine();
        let seed = store_data_routed(
            ProcessAuthority::empty(),
            crate::ComponentOutputMode::Serial,
            |_| {},
        );
        let open = open_test_file(
            &seed,
            "/append.txt",
            Some(b"first\n"),
            FsDescriptorFlags::WRITE,
        );
        assert_eq!(block_on(open.lock_position()).get(), 0);
        let namespace = seed.filesystem().clone();
        let mut data = store_data_routed(
            ProcessAuthority::empty(),
            crate::ComponentOutputMode::RoutedChild {
                stdin: crate::ComponentInputRoute::Closed,
                stdout: file_output_route(open.clone(), true),
                stderr: crate::ComponentOutputRoute::Discard,
            },
            |_| {},
        );
        *data.filesystem_mut() = namespace;

        let mut store = wasmtime::Store::new(&engine, data);
        cli_write_stream(&mut store, OutputStreamKind::Stdout, b"second\n".to_vec())
            .expect("first append write succeeds");
        assert_eq!(
            read_test_file(store.data(), "/append.txt"),
            b"first\nsecond\n"
        );
        assert_eq!(block_on(open.lock_position()).get(), 13);

        // Another writer appends concurrently while this descriptor's stored
        // offset is still 13; `O_APPEND` must land after the external write.
        {
            let resolved = store
                .data()
                .filesystem()
                .resolve("/append.txt")
                .expect("resolve append file");
            let payer = crate::StoragePayer::for_test();
            block_on(super::super::write_resolved(
                &resolved,
                helios_hal::fs::WritePosition::End,
                b"external\n",
                3,
                &payer,
            ))
            .expect("external append");
        }

        let cjk = "中文-日本語-한국어\n".as_bytes();
        cli_write_stream(&mut store, OutputStreamKind::Stdout, cjk.to_vec())
            .expect("second append write succeeds");
        let mut expected = b"first\nsecond\nexternal\n".to_vec();
        expected.extend_from_slice(cjk);
        assert_eq!(read_test_file(store.data(), "/append.txt"), expected);
        assert_eq!(block_on(open.lock_position()).get(), expected.len() as u64);
    }

    #[test]
    fn component_stderr_to_file_and_merged_stdout_stderr_share_offset() {
        let engine = async_engine();
        let seed = store_data_routed(
            ProcessAuthority::empty(),
            crate::ComponentOutputMode::Serial,
            |_| {},
        );
        let err_open = open_test_file(&seed, "/err.txt", None, FsDescriptorFlags::WRITE);
        let merged_open = open_test_file(&seed, "/merged.txt", None, FsDescriptorFlags::WRITE);
        let namespace = seed.filesystem().clone();

        // Separate `2> /err.txt`.
        let mut err_data = store_data_routed(
            ProcessAuthority::empty(),
            crate::ComponentOutputMode::RoutedChild {
                stdin: crate::ComponentInputRoute::Closed,
                stdout: crate::ComponentOutputRoute::Discard,
                stderr: file_output_route(err_open.clone(), false),
            },
            |_| {},
        );
        *err_data.filesystem_mut() = namespace.clone();
        let mut err_store = wasmtime::Store::new(&engine, err_data);
        cli_write_stream(
            &mut err_store,
            OutputStreamKind::Stderr,
            b"err-line\n".to_vec(),
        )
        .expect("stderr file write succeeds");
        assert_eq!(read_test_file(err_store.data(), "/err.txt"), b"err-line\n");
        assert_eq!(block_on(err_open.lock_position()).get(), 9);

        // Merged `> /merged.txt 2>&1`: stdout and stderr share one open file description.
        let shared_route = file_output_route(merged_open.clone(), false);
        let mut merged_data = store_data_routed(
            ProcessAuthority::empty(),
            crate::ComponentOutputMode::RoutedChild {
                stdin: crate::ComponentInputRoute::Closed,
                stdout: shared_route.clone(),
                stderr: shared_route,
            },
            |_| {},
        );
        *merged_data.filesystem_mut() = namespace;
        let mut merged_store = wasmtime::Store::new(&engine, merged_data);
        cli_write_stream(
            &mut merged_store,
            OutputStreamKind::Stdout,
            b"out1\n".to_vec(),
        )
        .expect("stdout write 1");
        cli_write_stream(
            &mut merged_store,
            OutputStreamKind::Stderr,
            b"err1\n".to_vec(),
        )
        .expect("stderr write");
        cli_write_stream(
            &mut merged_store,
            OutputStreamKind::Stdout,
            b"out2\n".to_vec(),
        )
        .expect("stdout write 2");
        assert_eq!(
            read_test_file(merged_store.data(), "/merged.txt"),
            b"out1\nerr1\nout2\n"
        );
        assert_eq!(block_on(merged_open.lock_position()).get(), 15);
    }

    #[test]
    fn component_output_to_read_only_file_fails_without_writing_or_advancing_offset() {
        let engine = async_engine();
        let seed = store_data_routed(
            ProcessAuthority::empty(),
            crate::ComponentOutputMode::Serial,
            |_| {},
        );
        let open = open_test_file(&seed, "/ro.txt", Some(b"keep"), FsDescriptorFlags::READ);
        block_on(open.lock_position()).set(1);
        let namespace = seed.filesystem().clone();
        let route = file_output_route(open.clone(), false);
        let mut data = store_data_routed(
            ProcessAuthority::empty(),
            crate::ComponentOutputMode::RoutedChild {
                stdin: crate::ComponentInputRoute::Closed,
                stdout: route.clone(),
                stderr: route,
            },
            |_| {},
        );
        *data.filesystem_mut() = namespace;

        let mut store = wasmtime::Store::new(&engine, data);
        assert_eq!(
            cli_write_stream(&mut store, OutputStreamKind::Stdout, b"overwrite".to_vec()),
            Err(cli_types::ErrorCode::Io)
        );
        assert_eq!(
            cli_write_stream(&mut store, OutputStreamKind::Stderr, b"overwrite".to_vec()),
            Err(cli_types::ErrorCode::Io)
        );
        assert_eq!(read_test_file(store.data(), "/ro.txt"), b"keep");
        assert_eq!(block_on(open.lock_position()).get(), 1);
    }
}

#[cfg(test)]
pub(super) mod test_source {
    use super::*;
    use crate::wasmtime_adapter::component_host::service::test_store;
    use core::mem::MaybeUninit;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use wasmtime::component::WriteBuffer;

    #[derive(Default)]
    pub(crate) struct Reads {
        pub(crate) skipped: AtomicUsize,
        pub(crate) moved: AtomicUsize,
    }

    #[derive(Default)]
    pub(crate) struct TrackedBuffer {
        pub(crate) bytes: &'static [u8],
        pub(crate) reads: Arc<Reads>,
    }

    // SAFETY: take passes only initialized bytes and advances by exactly count.
    unsafe impl WriteBuffer<u8> for TrackedBuffer {
        fn remaining(&self) -> &[u8] {
            self.bytes
        }
        fn skip(&mut self, count: usize) {
            self.bytes = &self.bytes[count..];
            self.reads.skipped.fetch_add(count, Ordering::Relaxed);
        }
        fn take(&mut self, count: usize, fun: &mut dyn FnMut(&[MaybeUninit<u8>])) {
            let bytes = &self.bytes[..count];
            // SAFETY: MaybeUninit<u8> has u8's layout and all bytes are initialized.
            let uninit = unsafe { core::slice::from_raw_parts(bytes.as_ptr().cast(), bytes.len()) };
            fun(uninit);
            self.bytes = &self.bytes[count..];
            self.reads.moved.fetch_add(count, Ordering::Relaxed);
        }
    }

    impl StreamProducer<test_store::TestStoreData> for TrackedBuffer {
        type Item = u8;
        type Buffer = Self;
        fn poll_produce<'a>(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: wasmtime::StoreContextMut<'a, test_store::TestStoreData>,
            mut destination: Destination<'a, u8, Self>,
            _: bool,
        ) -> Poll<Result<StreamResult>> {
            destination.set_buffer(core::mem::take(self.get_mut()));
            Poll::Ready(Ok(StreamResult::Dropped))
        }
    }
}
