//! `procbench`: the process-model workloads of the benchmark suite.
//!
//! Every subcommand launches children through `helios:system/programs`,
//! which is the only way one Helios program starts another, and reports
//! what the design claims are about:
//!
//! - `startup <n> <child> [args..]` spawns `n` instances at once and measures
//!   each one's time to first output, then samples the memory the batch
//!   occupies while every child is still alive, and finally times the
//!   sequential destruction of the batch on its own.
//! - `spawn-wait <n> <child> [args..]` spawns and waits for one child at a
//!   time, `n` times.
//! - `pingpong <rounds> <bytes> <child> [args..]` sends `rounds` messages of
//!   `bytes` through the child's stdin and waits for each to come back.
//! - `stream <total> <child> [args..]` pushes `total` bytes through the child
//!   and drains them from its stdout concurrently.
//!
//! - `swap-cycle [--mib <n>] [--seed <n>] [--corrupt-page <index>] [--content <random|mixed>] [--phase-handshake] <procbench>`
//!   has a child of this same program (the `swap-child` role, started by the
//!   command itself) fill a patterned region and idle, evicts it by holding
//!   the machine under a busy allocation until the child has nothing
//!   resident, and requires every byte back and the swap-in counter to cover
//!   the region (`swap_cycle.rs`).
//!
//! `tools/bench/native/procbench.c` is the Linux counterpart with the same
//! subcommands and the same output lines.

#![forbid(unsafe_code)]

use std::env;
use std::num::ParseIntError;
use std::time::Instant;

use helios_api::channel;
use helios_api::programs::{self, Child, ChildTermination, ExecRequest, SpawnRequest};
use helios_api::wit_bindgen::{FutureReader, StreamReader};
use helios_api::{inspect, task};
use helios_bench_metrics::{LatencySamples, mib_per_second, report_metric};
use thiserror::Error;

mod swap_cycle;

const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const READ_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Error)]
enum ProcbenchError {
    #[error(
        "usage: procbench startup <n> <child> [args..] | spawn-wait <n> <child> [args..] | pingpong <rounds> <bytes> <child> [args..] | stream <total-bytes> <child> [args..] | swap-cycle [--mib <n>] [--seed <n>] [--corrupt-page <index>] [--content <random|mixed>] [--phase-handshake] <procbench>"
    )]
    Usage,
    #[error("unknown subcommand `{0}`")]
    UnknownCommand(String),
    #[error("invalid number `{raw}`")]
    InvalidNumber {
        raw: String,
        #[source]
        source: ParseIntError,
    },
    #[error("spawning {path} failed: {kind:?}: {detail}")]
    Spawn {
        path: String,
        kind: programs::SpawnErrorKind,
        detail: String,
    },
    #[error("executing {path} failed: {kind:?}: {detail}")]
    Exec {
        path: String,
        kind: programs::ExecErrorKind,
        detail: String,
    },
    #[error("child {path} {termination}; its stderr said: {stderr}")]
    ChildFailed {
        path: String,
        termination: ChildTermination,
        stderr: String,
    },
    #[error("child {path} closed its stdout before producing output")]
    NoOutput { path: String },
    #[error("child returned a corrupted message in round {round}")]
    CorruptEcho { round: u64 },
    #[error("the child's stdin closed after {written} of {total} bytes")]
    StdinClosed { written: u64, total: u64 },
    #[error("a held child could not be released")]
    Release(#[from] programs::StdinClosed),
    #[error("the child echoed {echoed} bytes, expected {expected}")]
    ShortStream { echoed: u64, expected: u64 },
    #[error("a worker task ended without reporting its result")]
    WorkerLost,
    #[error("the machine reports no swap: `Sample.swap` is absent")]
    SwapUnavailable,
    #[error("--corrupt-page {page} is outside the child's {pages} pages")]
    CorruptPageOutOfRange { page: u64, pages: u64 },
    #[error("allocating {bytes} bytes failed")]
    HogAllocation { bytes: usize },
    #[error(
        "available memory fell to {available_bytes} of {total_bytes} bytes before swap moved a page (pages_out {pages_out}, baseline {baseline_pages_out})"
    )]
    MemoryFloor {
        available_bytes: u64,
        total_bytes: u64,
        pages_out: u64,
        baseline_pages_out: u64,
    },
    #[error(
        "{resident_bytes} bytes of the child's {child_pages} pages were still resident after {waited:?} (pages_out {pages_out} from baseline {baseline_pages_out}, hog {hog_bytes} bytes)"
    )]
    SwapOutDeadline {
        waited: std::time::Duration,
        resident_bytes: u64,
        pages_out: u64,
        baseline_pages_out: u64,
        child_pages: u64,
        hog_bytes: usize,
    },
    #[error("swap read {pages_in} pages back in, fewer than the child's {child_pages}")]
    SwapInShort { pages_in: u64, child_pages: u64 },
    #[error("the child was expected to report `{expected}` but its output was `{output}`")]
    ChildReport { expected: String, output: String },
    #[error(
        "page {page} differs at offset {offset}: expected {expected:#04x}, found {actual:#04x}"
    )]
    PageMismatch {
        page: u64,
        offset: usize,
        expected: u8,
        actual: u8,
    },
    #[error("the child's standard I/O failed: {source}")]
    ChildIo {
        #[source]
        source: std::io::Error,
    },
    #[error("the parent closed the child's stdin without waking it")]
    NeverWoken,
    #[error("the host closed stdin before acknowledging phase `{phase}`")]
    PhaseHandshakeClosed { phase: &'static str },
}

#[derive(Clone)]
struct ChildSpec {
    path: String,
    args: Vec<String>,
}

impl ChildSpec {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self, ProcbenchError> {
        let path = args.next().ok_or(ProcbenchError::Usage)?;
        Ok(Self {
            path,
            args: args.collect(),
        })
    }

    fn name(&self) -> String {
        self.path
            .rsplit('/')
            .next()
            .unwrap_or(&self.path)
            .to_owned()
    }

    fn spawn_request(&self) -> SpawnRequest {
        SpawnRequest {
            name: self.name(),
            args: self.args.clone(),
            env: Vec::new(),
            path: self.path.clone(),
            cwd: None,
            sockets: Vec::new(),
            capability_grants: Vec::new(),
        }
    }

    async fn spawn(&self) -> Result<Child, ProcbenchError> {
        programs::spawn(self.spawn_request())
            .await
            .map_err(|error| ProcbenchError::Spawn {
                path: self.path.clone(),
                kind: error.kind,
                detail: error.detail,
            })
    }
}

#[helios_api::main]
async fn main() -> Result<(), ProcbenchError> {
    let mut args = env::args().skip(1);
    let command = args.next().ok_or(ProcbenchError::Usage)?;
    match command.as_str() {
        "startup" => {
            let count = parse_number(args.next())?;
            startup(count, ChildSpec::parse(args)?).await
        }
        "spawn-wait" => {
            let count = parse_number(args.next())?;
            spawn_wait(count, ChildSpec::parse(args)?).await
        }
        "pingpong" => {
            let rounds = parse_number(args.next())?;
            let bytes = parse_number(args.next())?;
            pingpong(rounds, bytes, ChildSpec::parse(args)?).await
        }
        "stream" => {
            let total = parse_number(args.next())?;
            stream(total, ChildSpec::parse(args)?).await
        }
        "swap-cycle" => {
            let mut args = args.peekable();
            let options = swap_cycle::Options::parse(&mut args)?;
            swap_cycle::swap_cycle(options, ChildSpec::parse(args)?).await
        }
        "swap-child" => swap_cycle::swap_child(args).await,
        "swap-hog" => swap_cycle::swap_hog().await,
        other => Err(ProcbenchError::UnknownCommand(other.to_owned())),
    }
}

fn parse_number(raw: Option<String>) -> Result<u64, ProcbenchError> {
    let raw = raw.ok_or(ProcbenchError::Usage)?;
    let value = raw
        .parse::<u64>()
        .map_err(|source| ProcbenchError::InvalidNumber { raw, source })?;
    if value == 0 {
        return Err(ProcbenchError::Usage);
    }
    Ok(value)
}

/// A child of a `startup` batch, held with the stdout endpoint it was
/// measured through.
///
/// The reader is part of the child, not a probe that ends with the
/// measurement: dropping it closes the child's stdout, and the next
/// write the child makes fails with a broken pipe, which kills a
/// `hello hold` that is only waiting for its stdin to close (#183).
/// `tools/bench/native/procbench.c` holds the matching descriptor open
/// for the same reason, and closes it only when it dismantles the batch.
struct HeldChild {
    child: Child,
    _stdout: StreamReader<u8>,
    _stdout_done: FutureReader<Result<(), ()>>,
}

fn available_memory_bytes() -> u64 {
    inspect::snapshot_prefixes(&["/kernel/memory/available-bytes"], 4)
        .ok()
        .and_then(|snap| {
            snap.entries.into_iter().find_map(|entry| {
                (entry.path == "/kernel/memory/available-bytes").then_some(entry.value)
            })
        })
        .and_then(|value| match value {
            inspect::Value::Unsigned64(bytes) => Some(bytes),
            _ => None,
        })
        .unwrap_or(0)
}

async fn startup(count: u64, child: ChildSpec) -> Result<(), ProcbenchError> {
    let memory_before = available_memory_bytes();
    let (tx, rx) = channel::bounded(usize::try_from(count).expect("count fits usize"));
    let batch_started = Instant::now();
    for _ in 0..count {
        let child = child.clone();
        let tx = tx.clone();
        task::spawn(async move {
            let outcome = spawn_until_first_output(&child).await;
            // The receiver only disappears when main already failed, and
            // then there is nobody left to report to.
            let _ = tx.send(outcome).await;
        });
    }
    drop(tx);

    let mut samples =
        LatencySamples::with_capacity(usize::try_from(count).expect("count fits usize"));
    let mut children = Vec::with_capacity(usize::try_from(count).expect("count fits usize"));
    for _ in 0..count {
        let (child, elapsed) = rx.recv().await.map_err(|_| ProcbenchError::WorkerLost)??;
        samples.record(elapsed);
        children.push(child);
    }
    let batch_elapsed = batch_started.elapsed();

    // Every child is alive and blocked on stdin here, so the difference in
    // available memory is what the batch costs the kernel. The per-instance
    // registry (`helios:system/instances`) is not consulted: it belongs to
    // the privileged debugger world, and the batch is proven alive by
    // construction, since every child has written its first line and none
    // has had its stdin closed yet.
    let memory_after = available_memory_bytes();

    // The batch is dismantled from this one task, so the hundred instances
    // are destroyed one after another on whichever processor this task runs
    // on, and everything each of them allocated is freed from there. That is
    // a different shape of load from the spawn above, which ran on every
    // processor at once, and it is timed separately for that reason: a change
    // to the kernel allocator can leave `batch_ms` untouched and still be
    // paid for here, which is how the regression of #169 stayed invisible to
    // three passes that compared `batch_ms` alone.
    let teardown_started = Instant::now();
    for held in children {
        // Closing stdin releases a `hello hold` child; the batch is
        // dismantled only after its footprint was sampled. The stdout
        // endpoint the child was measured through goes with it, so no
        // child outlives its own pipe.
        held.child.write_stdin(Vec::new()).await?;
        wait_child(held.child, &child.path).await?;
    }
    let teardown_elapsed = teardown_started.elapsed();

    println!("instance-startup:{count}");
    samples.report("first_output");
    report_metric(
        "batch_ms",
        format!("{:.3}", batch_elapsed.as_secs_f64() * 1_000.0),
    );
    report_metric(
        "teardown_ms",
        format!("{:.3}", teardown_elapsed.as_secs_f64() * 1_000.0),
    );
    report_metric(
        "memory_per_instance_bytes",
        memory_before.saturating_sub(memory_after) / count,
    );
    Ok(())
}

async fn spawn_until_first_output(
    child: &ChildSpec,
) -> Result<(HeldChild, std::time::Duration), ProcbenchError> {
    let started = Instant::now();
    let handle = child.spawn().await?;
    let (mut stdout, stdout_done) = handle.stdout();
    let (result, chunk) = stdout.read(Vec::with_capacity(READ_CHUNK_BYTES)).await;
    let elapsed = started.elapsed();
    if chunk.is_empty() && helios_api::stream_closed(result) {
        return Err(ProcbenchError::NoOutput {
            path: child.path.clone(),
        });
    }
    Ok((
        HeldChild {
            child: handle,
            _stdout: stdout,
            _stdout_done: stdout_done,
        },
        elapsed,
    ))
}

async fn wait_child(child: Child, path: &str) -> Result<(), ProcbenchError> {
    // The reader is taken before the wait so a failing child's own
    // account of the failure survives; a child that exits cleanly costs
    // one closed stream and nothing else.
    let (mut stderr, _completion) = child.stderr();
    let status = child.wait().await.map_err(|error| ProcbenchError::Spawn {
        path: path.to_owned(),
        kind: error.kind,
        detail: error.detail,
    })?;
    if status.termination != ChildTermination::Exited(0) {
        let mut captured = Vec::new();
        loop {
            let (result, chunk) = stderr.read(Vec::with_capacity(READ_CHUNK_BYTES)).await;
            captured.extend_from_slice(&chunk);
            if chunk.is_empty() && helios_api::stream_closed(result) {
                break;
            }
        }
        return Err(ProcbenchError::ChildFailed {
            path: path.to_owned(),
            termination: status.termination,
            stderr: String::from_utf8_lossy(&captured).trim().to_owned(),
        });
    }
    Ok(())
}

async fn spawn_wait(count: u64, child: ChildSpec) -> Result<(), ProcbenchError> {
    let mut samples =
        LatencySamples::with_capacity(usize::try_from(count).expect("count fits usize"));
    for _ in 0..count {
        let started = Instant::now();
        let result = programs::exec(ExecRequest {
            name: child.name(),
            args: child.args.clone(),
            env: Vec::new(),
            path: child.path.clone(),
            cwd: None,
            stdin: Vec::new(),
            hint: None,
            capability_grants: Vec::new(),
        })
        .await
        .map_err(|error| ProcbenchError::Exec {
            path: child.path.clone(),
            kind: error.kind,
            detail: error.detail,
        })?;
        samples.record(started.elapsed());
        if result.exit_code != 0 {
            return Err(ProcbenchError::ChildFailed {
                path: child.path.clone(),
                termination: ChildTermination::Exited(result.exit_code),
                stderr: String::from_utf8_lossy(&result.output.stderr)
                    .trim()
                    .to_owned(),
            });
        }
    }
    println!("spawn-wait:{count}");
    samples.report("spawn_wait");
    Ok(())
}

async fn pingpong(rounds: u64, bytes: u64, child: ChildSpec) -> Result<(), ProcbenchError> {
    let message_len = usize::try_from(bytes).expect("message size fits usize");
    let handle = child.spawn().await?;
    let (mut writer, reader) = helios_api::bindings::wit_stream::new::<u8>();
    let stdin_done = handle.pipe_stdin(reader);
    let (mut stdout, _completion) = handle.stdout();

    let mut samples =
        LatencySamples::with_capacity(usize::try_from(rounds).expect("rounds fit usize"));
    let mut message = vec![0u8; message_len];
    let mut write_buf = Vec::with_capacity(message_len);
    let mut reply = Vec::with_capacity(message_len);
    for round in 0..rounds {
        for (index, byte) in message.iter_mut().enumerate() {
            *byte = (round as usize + index) as u8;
        }
        write_buf.clear();
        write_buf.extend_from_slice(&message);
        reply.clear();
        let started = Instant::now();
        write_buf = writer.write_all(write_buf).await;
        if !write_buf.is_empty() {
            return Err(ProcbenchError::StdinClosed {
                written: round * bytes,
                total: rounds * bytes,
            });
        }
        while reply.len() < message_len {
            let prev = reply.len();
            let (result, buf) = stdout.read(reply).await;
            reply = buf;
            if reply.len() == prev && helios_api::stream_closed(result) {
                return Err(ProcbenchError::NoOutput {
                    path: child.path.clone(),
                });
            }
        }
        samples.record(started.elapsed());
        if reply != message {
            return Err(ProcbenchError::CorruptEcho { round });
        }
    }
    drop(writer);
    let _ = std::future::IntoFuture::into_future(stdin_done).await;
    wait_child(handle, &child.path).await?;

    println!("pipe-pingpong:{rounds}");
    samples.report("rtt");
    Ok(())
}

/// Fills `buf` with `len` bytes of the `(start + index) as u8` ramp without
/// pre-zeroing or running a per-byte scalar Wasm loop.
///
/// The native `procbench.c` counterpart relies on `cc -O2` to auto-vectorize
/// the byte ramp without zeroing `chunk` first; `wasm32-wasip3` builds without
/// `simd128` for `riscv64gc` portability, so writing via 4 KiB blocks turns
/// 65,536 scalar stores and loop-header checks per chunk into 16 bulk copies.
fn fill_stream_chunk(buf: &mut Vec<u8>, start: u64, len: usize) {
    const PERIOD: usize = 256;
    const BLOCK: usize = 4096;

    buf.clear();
    let base = start as u8;
    let mut block = [0u8; BLOCK];
    for (index, byte) in block[..PERIOD].iter_mut().enumerate() {
        *byte = base.wrapping_add(index as u8);
    }
    let mut filled = PERIOD;
    while filled < BLOCK {
        block.copy_within(..filled, filled);
        filled *= 2;
    }

    let full_blocks = len / BLOCK;
    for _ in 0..full_blocks {
        buf.extend_from_slice(&block);
    }
    let tail = len % BLOCK;
    if tail != 0 {
        buf.extend_from_slice(&block[..tail]);
    }
}

async fn stream(total: u64, child: ChildSpec) -> Result<(), ProcbenchError> {
    let handle = child.spawn().await?;
    let (mut writer, reader) = helios_api::bindings::wit_stream::new::<u8>();
    let stdin_done = handle.pipe_stdin(reader);
    let (mut stdout, _completion) = handle.stdout();

    let started = Instant::now();
    let (tx, rx) = channel::bounded(1);
    task::spawn(async move {
        let mut chunk = Vec::with_capacity(STREAM_CHUNK_BYTES);
        let mut written = 0u64;
        let outcome = loop {
            if written >= total {
                break Ok(());
            }
            let len = usize::try_from((total - written).min(STREAM_CHUNK_BYTES as u64))
                .expect("chunk fits usize");
            fill_stream_chunk(&mut chunk, written, len);
            chunk = writer.write_all(chunk).await;
            if !chunk.is_empty() {
                break Err(ProcbenchError::StdinClosed { written, total });
            }
            written += len as u64;
        };
        drop(writer);
        let _ = std::future::IntoFuture::into_future(stdin_done).await;
        let _ = tx.send(outcome).await;
    });

    let mut read_buf = Vec::with_capacity(READ_CHUNK_BYTES);
    let mut echoed = 0u64;
    loop {
        read_buf.clear();
        let (result, buf) = stdout.read(read_buf).await;
        read_buf = buf;
        echoed += read_buf.len() as u64;
        if read_buf.is_empty() && helios_api::stream_closed(result) {
            break;
        }
    }
    let elapsed = started.elapsed();
    rx.recv().await.map_err(|_| ProcbenchError::WorkerLost)??;
    wait_child(handle, &child.path).await?;
    if echoed != total {
        return Err(ProcbenchError::ShortStream {
            echoed,
            expected: total,
        });
    }

    println!("pipe-stream:{total}");
    report_metric("mib_per_s", mib_per_second(total, elapsed));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::fill_stream_chunk;

    #[test]
    fn fill_stream_chunk_matches_byte_ramp() {
        let mut buf = Vec::with_capacity(65536);
        for (start, len) in [(0u64, 65536usize), (13, 4109), (255, 17), (1024, 0)] {
            fill_stream_chunk(&mut buf, start, len);
            assert_eq!(buf.len(), len);
            for (index, &byte) in buf.iter().enumerate() {
                assert_eq!(byte, (start as usize + index) as u8);
            }
        }
    }
}
