use helios_hal::pmm::PhysFrame;
use lz4_flex::block::{
    CompressTable, compress_into_with_table, decompress_into, get_maximum_output_size,
};

use super::slot::Gate;

const PAGE: usize = PhysFrame::SIZE;

fn cjk_text_page() -> [u8; PAGE] {
    let line = "page 001: 春眠不覚暁 / 春はあけぼの / 봄날은 간다 — Helios zpool\n".as_bytes();
    core::array::from_fn(|i| line[i % line.len()])
}

fn noise_page(seed: u64) -> [u8; PAGE] {
    let mut state = seed | 1;
    core::array::from_fn(|_| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as u8
    })
}

#[test]
fn lz4_round_trips_cjk_text_and_passes_default_gate() {
    let page = cjk_text_page();
    let mut block = alloc::vec![0_u8; get_maximum_output_size(PAGE)];
    let mut table = CompressTable::default();
    let len = compress_into_with_table(&page, &mut block, &mut table).expect("compress text");

    let gate = Gate::new(45).expect("default 45-granule gate");
    let accepted = gate.accept(len).expect("repetitive CJK text passes gate");
    assert_eq!(accepted.get(), len);

    let mut out = [0_u8; PAGE];
    let decoded = decompress_into(&block[..len], &mut out).expect("decompress");
    assert_eq!(decoded, PAGE);
    assert_eq!(out, page);
}

#[test]
fn incompressible_random_page_is_rejected_by_gate() {
    let page = noise_page(0x5eed_cafe);
    let mut block = alloc::vec![0_u8; get_maximum_output_size(PAGE)];
    let mut table = CompressTable::default();
    let len = compress_into_with_table(&page, &mut block, &mut table).expect("compress noise");

    let gate = Gate::new(45).expect("default 45-granule gate");
    assert!(
        gate.accept(len).is_none(),
        "random noise ({len} bytes) must be rejected by the compressibility gate"
    );
}
