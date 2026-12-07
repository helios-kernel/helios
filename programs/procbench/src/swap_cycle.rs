//! `procbench swap-cycle`: proves that swap returns every byte of an
//! evicted instance.
//!
//! The parent spawns a child of the same program in the `swap-child`
//! role. The child fills a region with a per-page pattern and blocks on
//! its stdin. The parent waits out the idle threshold, then holds a
//! growing allocation that it keeps touching, so the child is the only
//! eviction candidate, until the child reports no resident bytes of its
//! own (`child.resident-bytes`; the machine-wide swap-out counter also
//! counts other instances' pages and the child's pages outside the
//! region, so it only feeds the deadline and the metrics). It then wakes
//! the child, which verifies every byte, and requires the swap-in
//! counter to cover the region's pages as well.

use std::hint::black_box;
use std::io::{self, Read as _, Write as _};
use std::time::{Duration, Instant};

use helios_api::wit_bindgen::StreamReader;
use helios_api::{inspect, task};
use helios_bench_metrics::report_metric;

use crate::{ChildSpec, ProcbenchError, READ_CHUNK_BYTES, wait_child};

/// The kernel's page size; the unit swap moves and the counters count.
const PAGE_BYTES: usize = 4096;
const PAGES_PER_MIB: u64 = (1024 * 1024 / PAGE_BYTES) as u64;

/// How long an instance has to have been off every processor before the
/// swap policy evicts it: `IDLE_SWAP_AFTER` in `kernel/src/memory/swap.rs`.
const IDLE_SWAP_AFTER: Duration = Duration::from_secs(10);

/// How often the swap policy runs: `SWAP_TICK` in
/// `kernel/src/memory/swap.rs`. The hog loop runs once per tick.
const SWAP_TICK: Duration = Duration::from_millis(500);

/// Bytes one swap pass moves: `SWAP_BATCH_BYTES` in
/// `kernel/src/memory/swap.rs`.
const SWAP_BATCH_BYTES: u64 = 2 * 1024 * 1024;

/// The overall eviction deadline allows this many times the nominal
/// single-batch-per-tick duration so aging passes, other idle instances,
/// and emulated (TCG) guests have room to finish evicting.
const DEADLINE_FACTOR: u32 = 10;

/// Minimum overall eviction deadline for small regions (such as `--mib 4`),
/// which still share the swap task with idle system instances.
const MIN_EVICTION_DEADLINE: Duration = Duration::from_secs(60);

/// Fail fast if neither `pages_out` nor the child's resident bytes improve
/// for this long after eviction has started.
const STALL_DEADLINE: Duration = Duration::from_secs(30);

/// Bytes the hog grows by when swap has not started moving pages.
///
/// The Yellow band is a quarter of the user pool, per
/// `PressureLevel::from_free_fraction` in `kernel/src/exec/compaction.rs`
/// (free fraction 25 % to 50 %), so a step this size cannot cross it
/// within one tick.
const HOG_STEP_BYTES: usize = 8 * 1024 * 1024;

/// Defaults of the options the usage line documents.
const DEFAULT_MIB: u64 = 64;
const DEFAULT_SEED: u64 = 0x5eed_5eed_5eed_5eed;

/// The child's first stdout line is `filled=<pages>`; its last is
/// `verified=<pages>`.
const FILLED_PREFIX: &str = "filled=";
const VERIFIED_PREFIX: &str = "verified=";

/// The parent's options.
#[derive(Debug)]
pub(crate) struct Options {
    mib: u64,
    seed: u64,
    corrupt_page: Option<u64>,
}

impl Options {
    /// Parses `[--mib <n>] [--seed <n>] [--corrupt-page <index>]`, and
    /// leaves the iterator at the first argument that is not an option.
    pub(crate) fn parse(
        args: &mut std::iter::Peekable<impl Iterator<Item = String>>,
    ) -> Result<Self, ProcbenchError> {
        let mut options = Self {
            mib: DEFAULT_MIB,
            seed: DEFAULT_SEED,
            corrupt_page: None,
        };
        while let Some(flag) = args.next_if(|argument| argument.starts_with("--")) {
            let value = parse_u64(args.next())?;
            match flag.as_str() {
                "--mib" if value > 0 => options.mib = value,
                "--seed" => options.seed = value,
                "--corrupt-page" => options.corrupt_page = Some(value),
                _ => return Err(ProcbenchError::Usage),
            }
        }
        if let Some(page) = options.corrupt_page {
            let pages = options.mib * PAGES_PER_MIB;
            if page >= pages {
                return Err(ProcbenchError::CorruptPageOutOfRange { page, pages });
            }
        }
        Ok(options)
    }
}

fn parse_u64(raw: Option<String>) -> Result<u64, ProcbenchError> {
    let raw = raw.ok_or(ProcbenchError::Usage)?;
    raw.parse::<u64>()
        .map_err(|source| ProcbenchError::InvalidNumber { raw, source })
}

/// SplitMix64, the generator the per-page pattern is expanded from.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Writes page `index`'s pattern: SplitMix64 seeded with `seed ^ index`,
/// laid out as little-endian words.
fn fill_page(seed: u64, index: u64, page: &mut [u8]) {
    let mut generator = SplitMix64(seed ^ index);
    for word in page.as_chunks_mut::<{ size_of::<u64>() }>().0 {
        word.copy_from_slice(&generator.next().to_le_bytes());
    }
}

/// Fills every page in `region` with its per-page pattern and, when
/// `corrupt_page` is set, flips the first byte of that page.
fn fill_region(seed: u64, region: &mut [u8], corrupt_page: Option<u64>) {
    let (pages, remainder) = region.as_chunks_mut::<PAGE_BYTES>();
    debug_assert!(remainder.is_empty());
    for (index, page) in pages.iter_mut().enumerate() {
        fill_page(seed, index as u64, page);
    }
    if let Some(page) = corrupt_page {
        // `Options::parse` bounds the index by the page count.
        let index = usize::try_from(page).expect("page fits usize");
        pages[index][0] ^= 0xFF;
    }
}

/// Checks every page in `region` against its expected pattern, returning the
/// first mismatching page and byte offset.
fn verify_region(seed: u64, region: &[u8]) -> Result<(), ProcbenchError> {
    let (pages, remainder) = region.as_chunks::<PAGE_BYTES>();
    debug_assert!(remainder.is_empty());
    let mut expected = [0u8; PAGE_BYTES];
    for (index, page) in pages.iter().enumerate() {
        fill_page(seed, index as u64, &mut expected);
        if let Some(offset) = page.iter().zip(&expected).position(|(a, e)| a != e) {
            return Err(ProcbenchError::PageMismatch {
                page: index as u64,
                offset,
                expected: expected[offset],
                actual: page[offset],
            });
        }
    }
    Ok(())
}

/// The swap counters at one instant.
#[derive(Clone, Copy)]
struct Counters {
    pages_out: u64,
    pages_in: u64,
    pages_out_zero: u64,
    pages_out_store: u64,
    pages_out_disk_raw: u64,
    pages_out_disk_compressed: u64,
    faults_zero: u64,
    faults_store: u64,
    faults_disk: u64,
}

struct SwapMemorySample {
    counters: Counters,
    memory_total_bytes: u64,
    memory_available_bytes: u64,
}

fn read_u64(entries: &[inspect::Entry], path: &str) -> Option<u64> {
    entries.iter().find_map(|entry| {
        if entry.path == path {
            match entry.value {
                inspect::Value::Unsigned64(v) => Some(v),
                _ => None,
            }
        } else {
            None
        }
    })
}

fn swap_memory_sample() -> Result<SwapMemorySample, ProcbenchError> {
    let snap = inspect::snapshot_prefixes(&["/kernel/swap", "/kernel/memory"], 256)
        .map_err(|_| ProcbenchError::SwapUnavailable)?;
    let pages_out =
        read_u64(&snap.entries, "/kernel/swap/pages-out").ok_or(ProcbenchError::SwapUnavailable)?;
    let pages_in =
        read_u64(&snap.entries, "/kernel/swap/pages-in").ok_or(ProcbenchError::SwapUnavailable)?;
    let memory_total_bytes = read_u64(&snap.entries, "/kernel/memory/total-bytes").unwrap_or(0);
    let memory_available_bytes =
        read_u64(&snap.entries, "/kernel/memory/available-bytes").unwrap_or(0);
    Ok(SwapMemorySample {
        counters: Counters {
            pages_out,
            pages_in,
            pages_out_zero: read_u64(&snap.entries, "/kernel/swap/zero/pages-out").unwrap_or(0),
            pages_out_store: read_u64(&snap.entries, "/kernel/swap/store/pages-out").unwrap_or(0),
            pages_out_disk_raw: read_u64(&snap.entries, "/kernel/swap/disk/pages-out-raw")
                .unwrap_or(0),
            pages_out_disk_compressed: read_u64(
                &snap.entries,
                "/kernel/swap/disk/pages-out-compressed",
            )
            .unwrap_or(0),
            faults_zero: read_u64(&snap.entries, "/kernel/swap/faults/zero/count").unwrap_or(0),
            faults_store: read_u64(&snap.entries, "/kernel/swap/faults/store/count").unwrap_or(0),
            faults_disk: read_u64(&snap.entries, "/kernel/swap/faults/disk/count").unwrap_or(0),
        },
        memory_total_bytes,
        memory_available_bytes,
    })
}

fn swap_counters() -> Result<Counters, ProcbenchError> {
    Ok(swap_memory_sample()?.counters)
}

/// A buffer the parent holds and keeps touching, so it is never idle.
struct Hog {
    chunks: Vec<Vec<u8>>,
    epoch: u8,
}

impl Hog {
    fn grow(&mut self) -> Result<(), ProcbenchError> {
        let mut chunk = Vec::new();
        chunk
            .try_reserve_exact(HOG_STEP_BYTES)
            .map_err(|_| ProcbenchError::HogAllocation {
                bytes: HOG_STEP_BYTES,
            })?;
        // Resizing writes every page, which is what makes it resident.
        chunk.resize(HOG_STEP_BYTES, self.epoch);
        self.chunks.push(chunk);
        Ok(())
    }

    /// Writes one byte of every page, yielding between chunks so the
    /// executor is never pinned.
    async fn touch(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        for chunk in &mut self.chunks {
            for page in chunk.chunks_mut(PAGE_BYTES) {
                page[0] = self.epoch;
            }
            black_box(&*chunk);
            task::yield_now().await;
        }
    }
}

/// Reads the child's stdout into `output` until `until` holds for it, or
/// the stream closes, which reports whether `until` was reached.
async fn read_stdout(
    stdout: &mut StreamReader<u8>,
    output: &mut Vec<u8>,
    until: impl Fn(&[u8]) -> bool,
) -> bool {
    while !until(output) {
        let (result, chunk) = stdout.read(Vec::with_capacity(READ_CHUNK_BYTES)).await;
        output.extend_from_slice(&chunk);
        if chunk.is_empty() && helios_api::stream_closed(result) {
            return until(output);
        }
    }
    true
}

fn has_line(output: &[u8]) -> bool {
    output.contains(&b'\n')
}

/// Computes the overall eviction deadline for a child of `child_pages` pages.
fn eviction_deadline(child_pages: u64) -> Duration {
    let batches = (child_pages * PAGE_BYTES as u64).div_ceil(SWAP_BATCH_BYTES);
    let expected_eviction = SWAP_TICK * u32::try_from(batches).expect("batch count fits u32");
    (DEADLINE_FACTOR * expected_eviction).max(MIN_EVICTION_DEADLINE)
}

/// Whether the hog should allocate another step on a tick where `pages_out`
/// did not advance.
///
/// Before eviction starts, the hog grows until the machine enters Yellow
/// pressure (`free < 50 %`). Once eviction has started, an aging pass clears
/// access bits without advancing `pages_out`; growing blindly on those ticks
/// drives the machine into Red pressure and balloons the hog to 1 GiB+. Only
/// grow again when free memory climbs back to 40 % or more (approaching the
/// 50 % Green/Yellow boundary).
fn should_grow_hog(
    pages_out: u64,
    previous_pages_out: u64,
    eviction_started: bool,
    available_bytes: u64,
    total_bytes: u64,
) -> bool {
    if pages_out != previous_pages_out {
        return false;
    }
    if !eviction_started || total_bytes == 0 {
        return true;
    }
    available_bytes.saturating_mul(5) >= total_bytes.saturating_mul(2)
}

pub(crate) async fn swap_cycle(options: Options, child: ChildSpec) -> Result<(), ProcbenchError> {
    let child_pages = options.mib * PAGES_PER_MIB;
    let baseline = swap_counters()?;

    let child = ChildSpec {
        path: child.path,
        args: vec![
            "swap-child".to_owned(),
            options.mib.to_string(),
            options.seed.to_string(),
            options
                .corrupt_page
                .map_or_else(|| "-".to_owned(), |page| page.to_string()),
        ],
    };
    let handle = child.spawn().await?;
    let (mut stdout, _completion) = handle.stdout();
    let mut output = Vec::new();

    if !read_stdout(&mut stdout, &mut output, has_line).await {
        wait_child(handle, &child.path).await?;
        return Err(ProcbenchError::NoOutput { path: child.path });
    }
    let expected = format!("{FILLED_PREFIX}{child_pages}");
    if !String::from_utf8_lossy(&output).starts_with(&expected) {
        return Err(ProcbenchError::ChildReport {
            expected,
            output: String::from_utf8_lossy(&output).trim().to_owned(),
        });
    }

    // Counted from the first page that leaves memory, with a shorter stall
    // deadline when neither `pages_out` nor the child's resident bytes move.
    // How long the hog takes to reach Yellow pressure depends on the size of
    // the machine, so that phase is bounded by the memory floor below and not
    // by time.
    let deadline = eviction_deadline(child_pages);
    let mut eviction_started: Option<Instant> = None;
    let mut last_progress: Option<Instant> = None;
    let mut lowest_resident = u64::MAX;
    task::sleep(IDLE_SWAP_AFTER).await;

    let mut hog = Hog {
        chunks: Vec::new(),
        epoch: 0,
    };
    let mut previous = baseline.pages_out;
    loop {
        hog.touch().await;
        let sample = swap_memory_sample()?;
        // The machine-wide counter also moves for the parent's and other
        // instances' pages, so only the child's own figure ends the wait.
        let resident_bytes = handle.resident_bytes();
        if resident_bytes == 0 {
            break;
        }
        let evicted = sample.counters.pages_out.saturating_sub(baseline.pages_out);
        // A fail-fast guard against driving the machine into the OOM band
        // when swap never starts; it is not an estimate of pressure.
        if sample.counters.pages_out == baseline.pages_out
            && sample.memory_available_bytes.saturating_mul(8) < sample.memory_total_bytes
        {
            return Err(ProcbenchError::MemoryFloor {
                available_bytes: sample.memory_available_bytes,
                total_bytes: sample.memory_total_bytes,
                pages_out: sample.counters.pages_out,
                baseline_pages_out: baseline.pages_out,
            });
        }
        let now = Instant::now();
        if evicted != 0 && eviction_started.is_none() {
            eviction_started = Some(now);
            last_progress = Some(now);
        }
        if sample.counters.pages_out > previous || resident_bytes < lowest_resident {
            lowest_resident = lowest_resident.min(resident_bytes);
            if eviction_started.is_some() {
                last_progress = Some(now);
            }
        }
        if let Some(started) = eviction_started {
            let stalled = last_progress.is_some_and(|progress| progress.elapsed() > STALL_DEADLINE);
            if started.elapsed() > deadline || stalled {
                return Err(ProcbenchError::SwapOutDeadline {
                    waited: started.elapsed(),
                    resident_bytes,
                    pages_out: sample.counters.pages_out,
                    baseline_pages_out: baseline.pages_out,
                    child_pages,
                    hog_bytes: hog.chunks.len() * HOG_STEP_BYTES,
                });
            }
        }
        if should_grow_hog(
            sample.counters.pages_out,
            previous,
            eviction_started.is_some(),
            sample.memory_available_bytes,
            sample.memory_total_bytes,
        ) {
            hog.grow()?;
        }
        previous = sample.counters.pages_out;
        task::sleep(SWAP_TICK).await;
    }

    handle.write_stdin(vec![b'\n']).await?;
    read_stdout(&mut stdout, &mut output, |_| false).await;
    wait_child(handle, &child.path).await?;

    let text = String::from_utf8_lossy(&output);
    let reported = text
        .lines()
        .find_map(|line| line.strip_prefix(VERIFIED_PREFIX))
        .and_then(|pages| pages.trim().parse::<u64>().ok());
    if reported != Some(child_pages) {
        return Err(ProcbenchError::ChildReport {
            expected: format!("{VERIFIED_PREFIX}{child_pages}"),
            output: text.trim().to_owned(),
        });
    }
    let after = swap_counters()?;
    let pages_in = after.pages_in.saturating_sub(baseline.pages_in);
    if pages_in < child_pages {
        return Err(ProcbenchError::SwapInShort {
            pages_in,
            child_pages,
        });
    }

    println!("swap-cycle:{child_pages}");
    report_metric(
        "pages_out",
        after.pages_out.saturating_sub(baseline.pages_out),
    );
    report_metric(
        "pages_out_zero",
        after.pages_out_zero.saturating_sub(baseline.pages_out_zero),
    );
    report_metric(
        "pages_out_store",
        after
            .pages_out_store
            .saturating_sub(baseline.pages_out_store),
    );
    report_metric(
        "pages_out_disk_raw",
        after
            .pages_out_disk_raw
            .saturating_sub(baseline.pages_out_disk_raw),
    );
    report_metric(
        "pages_out_disk_compressed",
        after
            .pages_out_disk_compressed
            .saturating_sub(baseline.pages_out_disk_compressed),
    );
    report_metric("pages_in", pages_in);
    report_metric(
        "faults_zero",
        after.faults_zero.saturating_sub(baseline.faults_zero),
    );
    report_metric(
        "faults_store",
        after.faults_store.saturating_sub(baseline.faults_store),
    );
    report_metric(
        "faults_disk",
        after.faults_disk.saturating_sub(baseline.faults_disk),
    );
    report_metric("hog_bytes", hog.chunks.len() * HOG_STEP_BYTES);
    Ok(())
}

/// The `swap-child` role: `swap-child <mib> <seed> <corrupt-page|->`.
pub(crate) async fn swap_child(args: impl Iterator<Item = String>) -> Result<(), ProcbenchError> {
    let mut args = args;
    let mib = parse_u64(args.next())?;
    let seed = parse_u64(args.next())?;
    let corrupt_page = match args.next().ok_or(ProcbenchError::Usage)?.as_str() {
        "-" => None,
        raw => Some(parse_u64(Some(raw.to_owned()))?),
    };
    let pages = mib * PAGES_PER_MIB;
    let bytes = usize::try_from(pages * PAGE_BYTES as u64).expect("region fits usize");

    let mut region = Vec::new();
    region
        .try_reserve_exact(bytes)
        .map_err(|_| ProcbenchError::HogAllocation { bytes })?;
    region.resize(bytes, 0);
    fill_region(seed, &mut region, corrupt_page);

    // Blocking here is what leaves the child idle: nothing runs in it
    // until the parent writes to its stdin.
    println!("{FILLED_PREFIX}{pages}");
    io::stdout()
        .flush()
        .map_err(|source| ProcbenchError::ChildIo { source })?;
    let mut wake = [0u8; 1];
    let read = io::stdin()
        .lock()
        .read(&mut wake)
        .map_err(|source| ProcbenchError::ChildIo { source })?;
    if read == 0 {
        return Err(ProcbenchError::NeverWoken);
    }

    verify_region(seed, &region)?;
    println!("{VERIFIED_PREFIX}{pages}");
    io::stdout()
        .flush()
        .map_err(|source| ProcbenchError::ChildIo { source })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fill_and_verify_round_trip() {
        let mut region = vec![0u8; 8 * PAGE_BYTES];
        fill_region(DEFAULT_SEED, &mut region, None);
        verify_region(DEFAULT_SEED, &region).expect("uncorrupted region should verify");

        let mismatch = verify_region(DEFAULT_SEED ^ 1, &region)
            .expect_err("wrong seed should report page 0 mismatch");
        assert!(
            matches!(mismatch, ProcbenchError::PageMismatch { page: 0, .. }),
            "expected page 0 mismatch, got {mismatch:?}"
        );
    }

    #[test]
    fn corrupt_page_reports_exact_page_and_byte() {
        let mut region = vec![0u8; 16 * PAGE_BYTES];
        fill_region(DEFAULT_SEED, &mut region, Some(7));

        let err = verify_region(DEFAULT_SEED, &region)
            .expect_err("corrupted page should fail verification");
        match err {
            ProcbenchError::PageMismatch {
                page,
                offset,
                expected,
                actual,
            } => {
                assert_eq!(page, 7);
                assert_eq!(offset, 0);
                assert_eq!(actual, expected ^ 0xFF);
            }
            other => panic!("expected PageMismatch, got {other:?}"),
        }
    }

    #[test]
    fn verify_reports_first_mismatching_page_and_offset() {
        let mut region = vec![0u8; 8 * PAGE_BYTES];
        fill_region(DEFAULT_SEED, &mut region, None);

        // Corrupt a later page and two offsets in an earlier page; verify
        // must report the lowest page index and lowest offset within it.
        region[5 * PAGE_BYTES + 12] ^= 0x01;
        region[2 * PAGE_BYTES + 4000] ^= 0x80;
        let expected_byte = region[2 * PAGE_BYTES + 317];
        region[2 * PAGE_BYTES + 317] ^= 0x5A;

        let err = verify_region(DEFAULT_SEED, &region)
            .expect_err("multi-page corruption should report first mismatch");
        match err {
            ProcbenchError::PageMismatch {
                page,
                offset,
                expected,
                actual,
            } => {
                assert_eq!(page, 2);
                assert_eq!(offset, 317);
                assert_eq!(expected, expected_byte);
                assert_eq!(actual, expected_byte ^ 0x5A);
            }
            other => panic!("expected PageMismatch, got {other:?}"),
        }
    }

    #[test]
    fn options_parse_validates_corrupt_page_bounds() {
        let mut args = [
            "--mib",
            "4",
            "--seed",
            "42",
            "--corrupt-page",
            "1023",
            "/bin/procbench",
        ]
        .into_iter()
        .map(str::to_owned)
        .peekable();
        let options = Options::parse(&mut args).expect("valid options");
        assert_eq!(options.mib, 4);
        assert_eq!(options.seed, 42);
        assert_eq!(options.corrupt_page, Some(1023));
        assert_eq!(args.next().as_deref(), Some("/bin/procbench"));

        let mut oob = ["--mib", "1", "--corrupt-page", "256", "/bin/procbench"]
            .into_iter()
            .map(str::to_owned)
            .peekable();
        let err = Options::parse(&mut oob).expect_err("page == pages must fail");
        assert!(
            matches!(
                err,
                ProcbenchError::CorruptPageOutOfRange {
                    page: 256,
                    pages: 256
                }
            ),
            "expected CorruptPageOutOfRange, got {err:?}"
        );

        let mut zero_mib = ["--mib", "0", "/bin/procbench"]
            .into_iter()
            .map(str::to_owned)
            .peekable();
        let err = Options::parse(&mut zero_mib).expect_err("--mib 0 must fail");
        assert!(
            matches!(err, ProcbenchError::Usage),
            "expected Usage, got {err:?}"
        );
    }

    #[test]
    fn hog_stops_growing_inside_yellow_once_eviction_starts() {
        let total = 2 * 1024 * 1024 * 1024;
        // Before eviction starts, keep growing even at 35% free.
        assert!(should_grow_hog(0, 0, false, total * 35 / 100, total));
        // Once eviction has started, an aging tick at 35% free (Yellow) does
        // not grow the hog into Red pressure.
        assert!(!should_grow_hog(512, 512, true, total * 35 / 100, total));
        // If eviction frees enough memory to climb back to 45% free, grow
        // again so the machine stays in Yellow pressure.
        assert!(should_grow_hog(512, 512, true, total * 45 / 100, total));
        // Never grow on a tick that already advanced `pages_out`.
        assert!(!should_grow_hog(1024, 512, true, total * 45 / 100, total));
    }

    #[test]
    fn eviction_deadline_floors_small_regions_and_scales_large_ones() {
        assert_eq!(eviction_deadline(4 * PAGES_PER_MIB), MIN_EVICTION_DEADLINE);
        assert_eq!(
            eviction_deadline(64 * PAGES_PER_MIB),
            Duration::from_secs(160)
        );
    }
}
