use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::vec;
use std::vec::Vec;

use super::{COMPRESSED_PAGE_BYTES, CompressedPool};
use crate::test_processor_identity;
use helios_hal::cpu::ProcessorId;

std::thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

struct CountAlloc;

// SAFETY: all storage is allocated and freed by System. The counter is
// local to the calling thread and does not allocate.
unsafe impl GlobalAlloc for CountAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.set(ALLOCATIONS.get() + 1);
        // SAFETY: forward the caller's layout unchanged.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the pointer and layout are the pair returned by System.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static HEAP: CountAlloc = CountAlloc;

#[test]
fn decoding_on_a_cold_processor_never_allocates() {
    test_processor_identity::set(ProcessorId::new(0));
    let pool = CompressedPool::new(usize::MAX, 2);
    let source = include_bytes!("compressed.rs");
    // Repeat a kilobyte of text so even the fastest level admits the page.
    let page = core::array::from_fn(|i| source[i % 1024]);
    let short_run = core::array::from_fn(|i| source[i % 40]);
    let mut stored = Vec::new();
    for level in [-7, 1, 3, 4] {
        pool.set_level(level).unwrap();
        for bytes in [[0; COMPRESSED_PAGE_BYTES], short_run, page] {
            stored.push((pool.compress(&bytes).unwrap(), bytes));
        }
    }

    for processor in [1, 0] {
        test_processor_identity::set(ProcessorId::new(processor));
        let mut output = [0; COMPRESSED_PAGE_BYTES];
        for (compressed, expected) in &stored {
            let before = ALLOCATIONS.get();
            compressed.decompress_into(&mut output);
            assert_eq!(ALLOCATIONS.get(), before);
            assert_eq!(&output, expected);
        }
    }
}

// A single-segment zstd frame. Finish the page with an RLE block so
// each little table fixture fits the pool's normal admission threshold.
fn page_frame(blocks: &[(u32, &[u8])], prefix: &[u8]) -> (Vec<u8>, [u8; COMPRESSED_PAGE_BYTES]) {
    let mut bytes = vec![0x28, 0xb5, 0x2f, 0xfd, 0x60];
    bytes.extend_from_slice(&((COMPRESSED_PAGE_BYTES - 256) as u16).to_le_bytes());
    for &(kind, payload) in blocks {
        let header = (payload.len() as u32) << 3 | kind << 1;
        bytes.extend_from_slice(&header.to_le_bytes()[..3]);
        bytes.extend_from_slice(payload);
    }
    let tail = COMPRESSED_PAGE_BYTES - prefix.len();
    bytes.extend_from_slice(&((tail as u32) << 3 | 3).to_le_bytes()[..3]);
    bytes.push(0);
    let mut expected = [0; COMPRESSED_PAGE_BYTES];
    expected[..prefix.len()].copy_from_slice(prefix);
    (bytes, expected)
}

#[test]
fn each_table_mode_decodes_on_first_use_without_allocating() {
    // RFC 8878: modes 0x00, 0x54, 0xa8 and 0xfc select predefined, RLE,
    // compressed and repeat respectively for all three sequence tables.
    // Each sequence copies three bytes at offset one after one literal.
    let rle: &[u8] = &[8, b'x', 1, 0x54, 1, 0, 0, 1];
    let frames = [
        page_frame(&[(0, b"raw")], b"raw"),
        page_frame(&[(2, &[33, b'x', 0])], b"xxxx"), // RLE literals
        // Two-symbol Huffman tree with alternating one-bit literals.
        page_frame(
            &[(2, &[0x82, 0, 1, 0x80, 0x10, 0x55, 1, 0])],
            &[0, 1, 0, 1, 0, 1, 0, 1],
        ),
        page_frame(&[(2, &[8, b'x', 1, 0, 0, 0x10, 2])], b"xxxx"),
        page_frame(&[(2, rle), (2, &[8, b'y', 1, 0xfc, 1])], b"xxxxyyyy"),
        // Three 5-bit FSE tables containing only LL=1, OF=0 and ML=0.
        page_frame(
            &[(
                2,
                &[8, b'x', 1, 0xa8, 0x10, 0xf8, 1, 0xf0, 3, 0xf0, 3, 0, 0x80],
            )],
            b"xxxx",
        ),
    ];
    test_processor_identity::set(ProcessorId::new(0));
    let pool = CompressedPool::new(usize::MAX, frames.len());
    let stored: Vec<_> = frames
        .iter()
        .map(|(frame, expected)| (pool.store(pool.shared.row(), frame).unwrap(), expected))
        .collect();
    for first in 0..stored.len() {
        test_processor_identity::set(ProcessorId::new(first as u16));
        for (page, expected) in stored.iter().cycle().skip(first).take(stored.len()) {
            let mut actual = [0; COMPRESSED_PAGE_BYTES];
            let before = ALLOCATIONS.get();
            page.decompress_into(&mut actual);
            assert_eq!(ALLOCATIONS.get(), before);
            assert_eq!(&actual, *expected);
        }
    }
}
