use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use helios_hal::cpu::ProcessorId;
use helios_kernel::{COMPRESSED_PAGE_BYTES, CompressedPool};

thread_local! {
    static PROCESSOR: Cell<u16> = const { Cell::new(0) };
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

#[unsafe(no_mangle)]
extern "Rust" fn helios_current_processor() -> ProcessorId {
    ProcessorId::new(PROCESSOR.get())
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
    let pool = CompressedPool::new(usize::MAX, 2);
    let source = include_bytes!("../src/memory/compressed.rs");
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
        PROCESSOR.set(processor);
        let mut output = [0; COMPRESSED_PAGE_BYTES];
        for (compressed, expected) in &stored {
            let before = ALLOCATIONS.get();
            compressed.decompress_into(&mut output);
            assert_eq!(ALLOCATIONS.get(), before);
            assert_eq!(&output, expected);
        }
    }
}
