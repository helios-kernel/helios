//! Kernel wiring for [`helios_dma`]: re-exports the hardware-independent DMA
//! arena allocator and provides the periodic maintenance task that retires
//! excess empty chunks and retries refused chunk lends against a kernel
//! [`Timer`].

use core::time::Duration;

use helios_hal::cpu::Cpu;

pub use helios_dma::*;

use crate::exec::Timer;

/// How often idle elastic DMA arenas give excess empty chunks back to their
/// source.
pub const DMA_ARENA_RETIRE_INTERVAL: Duration = Duration::from_secs(5);

/// Empty chunks retained per request class in each elastic DMA arena during
/// periodic retirement so steady-state traffic avoids remapping on every burst.
pub const DMA_ARENA_RETAINED_CHUNKS: usize = 1;

/// Background maintenance task for a set of elastic DMA arenas.
///
/// Periodically retires excess empty chunks while retaining
/// [`DMA_ARENA_RETAINED_CHUNKS`] per request class, and reacts immediately when
/// any arena had a chunk lend refused by retiring empty chunks across all
/// arenas and retrying growth once memory returns to the source.
pub async fn maintain_dma_arenas<CpuImpl, S, D>(arenas: DmaArenas<S, D>, timer: Timer<CpuImpl>)
where
    CpuImpl: Cpu + Clone,
    S: ChunkSource + Clone,
    D: ChunkDomain,
{
    loop {
        let demand = arenas.demand_mark();
        if let Some(chunk_mark) = arenas.grow_refused().await {
            if arenas.retire_empty(0).await > 0 {
                continue;
            }
            let returned = core::pin::pin!(arenas.source().chunk_returned(chunk_mark));
            let sleep = core::pin::pin!(timer.sleep_for(DMA_ARENA_RETIRE_INTERVAL));
            let _ = futures::future::select(returned, sleep).await;
            continue;
        }
        let kicked = core::pin::pin!(arenas.demand_changed(demand));
        let sleep = core::pin::pin!(timer.sleep_for(DMA_ARENA_RETIRE_INTERVAL));
        match futures::future::select(kicked, sleep).await {
            futures::future::Either::Left(_) => {}
            futures::future::Either::Right(_) => {
                let _ = arenas.retire_empty(DMA_ARENA_RETAINED_CHUNKS).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use core::alloc::Layout;

    use futures_lite::future::block_on;
    use helios_hal::dma::{DmaBuffer, DmaMemory};
    use helios_hal::iommu::DmaAccess;
    use helios_hal::pmm::PhysFrame;

    use super::*;
    use crate::io::DirectChunkDomain;
    use crate::memory::{UserMemoryPool, UserPoolChunks};

    #[test]
    fn user_pool_chunks_backs_dma_arena_through_kernel_reexport() {
        let chunk_bytes = 16 * PhysFrame::SIZE;
        let pool_bytes = 4 * 1024 * 1024;
        let layout = Layout::from_size_align(pool_bytes, pool_bytes).expect("layout");
        // SAFETY: non-zero layout; leaked into a `'static` test pool like the
        // other `UserMemoryPool` unit tests in `kernel/src/memory/user.rs`.
        let base = unsafe { alloc::alloc::alloc_zeroed(layout) };
        assert!(!base.is_null(), "host memory");
        let start = base.addr();
        let pool: &'static UserMemoryPool = alloc::boxed::Box::leak(alloc::boxed::Box::new(
            UserMemoryPool::single_node(1, &[(start, start + pool_bytes)]),
        ));
        let source = UserPoolChunks::new(pool);
        let mut arenas = DmaArenas::new(source);
        let arena = arenas.arena(DirectChunkDomain::new(0), chunk_bytes, 1);
        let shared = SharedDmaArena::new(arena.clone());

        let mut buf = shared
            .allocate(
                Layout::from_size_align(PhysFrame::SIZE, PhysFrame::SIZE).expect("layout"),
                DmaAccess::READ | DmaAccess::WRITE,
            )
            .expect("allocate DMA buffer from UserPoolChunks");
        buf.as_mut().fill(0x42);
        assert_eq!(shared.device_range(buf.as_ref()), Ok(buf.device_address()));
        drop(buf);
        assert_eq!(block_on(arenas.retire_empty(0)), 1);
        assert_eq!(arena.stats().chunks, 0);
    }
}
