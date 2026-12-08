//! `swap-child`: WASI child program for the Linux + Wasmtime column of
//! `swap-cycle`.
//!
//! Mirrors the `swap-child` role of `programs/procbench/src/swap_cycle.rs`:
//! fills `<mib>` MiB with the requested page pattern (`random` or `mixed`),
//! prints `filled=<pages>`, blocks on stdin while the parent drives eviction,
//! times first-byte touch per page on wake (`bench.resume_*`), verifies every
//! byte exact, and prints `verified=<pages>`.

use std::hint::black_box;
use std::io::{self, Read as _, Write as _};
use std::num::ParseIntError;
use std::time::Instant;

use helios_bench_metrics::LatencySamples;
use thiserror::Error;

const PAGE_BYTES: usize = 4096;
const PAGES_PER_MIB: u64 = (1024 * 1024 / PAGE_BYTES) as u64;
const FILLED_PREFIX: &str = "filled=";
const VERIFIED_PREFIX: &str = "verified=";
const TEXT_CORPUS: &[u8] = include_str!("main.rs").as_bytes();

#[derive(Debug, Error)]
enum SwapChildError {
    #[error("usage: swap-child <mib> <seed> <corrupt-page|-> [random|mixed]")]
    Usage,
    #[error("invalid number `{raw}`: {source}")]
    InvalidNumber {
        raw: String,
        #[source]
        source: ParseIntError,
    },
    #[error("allocating {bytes} bytes failed")]
    Allocation { bytes: usize },
    #[error("standard I/O failed: {source}")]
    Io {
        #[source]
        source: io::Error,
    },
    #[error("the parent closed stdin without waking the child")]
    NeverWoken,
    #[error(
        "page {page} differs at offset {offset}: expected {expected:#04x}, found {actual:#04x}"
    )]
    PageMismatch {
        page: u64,
        offset: usize,
        expected: u8,
        actual: u8,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ContentKind {
    Random,
    Mixed,
}

impl ContentKind {
    fn parse(raw: Option<String>) -> Result<Self, SwapChildError> {
        match raw.as_deref() {
            None | Some("random") => Ok(Self::Random),
            Some("mixed") => Ok(Self::Mixed),
            Some(_) => Err(SwapChildError::Usage),
        }
    }
}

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

fn fill_random_page(seed: u64, index: u64, page: &mut [u8]) {
    let mut generator = SplitMix64(seed ^ index);
    for word in page.as_chunks_mut::<{ size_of::<u64>() }>().0 {
        word.copy_from_slice(&generator.next().to_le_bytes());
    }
}

fn fill_text_page(seed: u64, index: u64, page: &mut [u8]) {
    let tag = (seed ^ index).to_le_bytes();
    page[..tag.len()].copy_from_slice(&tag);
    let mut offset = usize::try_from(seed.wrapping_add(index.wrapping_mul(257))).unwrap_or(0)
        % TEXT_CORPUS.len();
    let mut written = tag.len();
    while written < page.len() {
        let available = TEXT_CORPUS.len() - offset;
        let take = available.min(page.len() - written);
        page[written..written + take].copy_from_slice(&TEXT_CORPUS[offset..offset + take]);
        written += take;
        offset = (offset + take) % TEXT_CORPUS.len();
    }
}

fn fill_page(seed: u64, index: u64, content: ContentKind, page: &mut [u8]) {
    match content {
        ContentKind::Random => fill_random_page(seed, index, page),
        ContentKind::Mixed => match index % 4 {
            0 => page.fill(0),
            1 | 2 => fill_text_page(seed, index, page),
            _ => fill_random_page(seed, index, page),
        },
    }
}

fn verify_region(seed: u64, content: ContentKind, region: &[u8]) -> Result<(), SwapChildError> {
    let mut expected = [0u8; PAGE_BYTES];
    for (index, page) in region.as_chunks::<PAGE_BYTES>().0.iter().enumerate() {
        fill_page(seed, index as u64, content, &mut expected);
        if let Some(offset) = page.iter().zip(&expected).position(|(a, e)| a != e) {
            return Err(SwapChildError::PageMismatch {
                page: index as u64,
                offset,
                expected: expected[offset],
                actual: page[offset],
            });
        }
    }
    Ok(())
}

fn parse_u64(raw: Option<String>) -> Result<u64, SwapChildError> {
    let raw = raw.ok_or(SwapChildError::Usage)?;
    raw.parse::<u64>()
        .map_err(|source| SwapChildError::InvalidNumber { raw, source })
}

fn main() -> Result<(), SwapChildError> {
    let mut args = std::env::args().skip(1);
    let mib = parse_u64(args.next())?;
    if mib == 0 {
        return Err(SwapChildError::Usage);
    }
    let seed = parse_u64(args.next())?;
    let corrupt_page = match args.next().ok_or(SwapChildError::Usage)?.as_str() {
        "-" => None,
        raw => Some(parse_u64(Some(raw.to_owned()))?),
    };
    let content = ContentKind::parse(args.next())?;
    let pages = mib * PAGES_PER_MIB;
    let bytes = usize::try_from(pages * PAGE_BYTES as u64).expect("region fits usize");

    let backing_bytes = bytes
        .checked_add(PAGE_BYTES)
        .expect("aligned region fits usize");
    let mut backing = Vec::new();
    backing
        .try_reserve_exact(backing_bytes)
        .map_err(|_| SwapChildError::Allocation {
            bytes: backing_bytes,
        })?;
    backing.resize(backing_bytes, 0);
    let align_offset = (PAGE_BYTES - (backing.as_ptr() as usize % PAGE_BYTES)) % PAGE_BYTES;
    let region = &mut backing[align_offset..align_offset + bytes];
    for (index, page) in region
        .as_chunks_mut::<PAGE_BYTES>()
        .0
        .iter_mut()
        .enumerate()
    {
        fill_page(seed, index as u64, content, page);
    }
    if let Some(page) = corrupt_page {
        let index = usize::try_from(page).map_err(|_| SwapChildError::Usage)?;
        let offset = index.checked_mul(PAGE_BYTES).ok_or(SwapChildError::Usage)?;
        if offset >= region.len() {
            return Err(SwapChildError::Usage);
        }
        region[offset] ^= 0xFF;
    }

    println!("{FILLED_PREFIX}{pages}");
    io::stdout()
        .flush()
        .map_err(|source| SwapChildError::Io { source })?;

    let mut wake = [0u8; 1];
    let read = io::stdin()
        .lock()
        .read(&mut wake)
        .map_err(|source| SwapChildError::Io { source })?;
    if read == 0 {
        return Err(SwapChildError::NeverWoken);
    }

    let mut samples =
        LatencySamples::with_capacity(usize::try_from(pages).expect("pages fit usize"));
    for page in region.as_chunks::<PAGE_BYTES>().0 {
        let started = Instant::now();
        black_box(page[0]);
        samples.record(started.elapsed());
    }

    verify_region(seed, content, region)?;
    samples.report("resume");
    println!("{VERIFIED_PREFIX}{pages}");
    io::stdout()
        .flush()
        .map_err(|source| SwapChildError::Io { source })
}
