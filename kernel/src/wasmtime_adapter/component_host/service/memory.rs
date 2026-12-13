use helios_hal::fs::{FilledWrite, FsResult, Landed, PreparedWrite, WriteProgress};
use helios_hal::vmm::{VirtAddr, VirtRange};
use thiserror::Error;

use super::*;
use crate::RegisteredTcpReadBuffer;
use crate::memory::{GuestResidency, SwapFaultError};
use crate::{FrameReservation, PagedBytes, UserMemoryPool};

pub(super) struct Preview1IovLayout {
    pub(super) iovs: Preview1Iovs,
    /// The sum of the iovec lengths: at most `u32::MAX`, the width of
    /// preview1's `size`, by construction.
    pub(super) byte_len: u32,
}

/// The `(offset, len)` spans of linear memory a guest's iovecs name, in
/// the order they fill, each checked to lie inside that memory
/// ([`Preview1AsyncMemory::iov_ranges`]).
pub(super) struct Preview1IovRanges(SmallVec<[(usize, usize); 8]>);

#[derive(Clone, Copy)]
pub(super) struct Preview1Memory {
    pub(super) base: usize,
    pub(super) len: usize,
    /// `true` when backed by a `wasmtime::SharedMemory` (`wasm_threads` +
    /// `shared_memory`), where another Wasm thread may concurrently read or
    /// mutate any byte. When `true`, host paths must never form Rust `&[u8]`
    /// or `&mut [u8]` references over the guest backing or execute non-atomic
    /// `memcpy`; all accesses go through atomic byte/word operations.
    pub(super) shared: bool,
}

impl Preview1Memory {
    /// View over an exclusively owned, non-shared Wasm linear memory.
    pub(super) fn exclusive_mut(bytes: &mut [u8]) -> Self {
        Self {
            base: bytes.as_mut_ptr() as usize,
            len: bytes.len(),
            shared: false,
        }
    }

    /// View over a `wasmtime::SharedMemory` at its current length, deriving a
    /// writable pointer through `UnsafeCell::raw_get`.
    pub(super) fn of_shared(memory: &SharedMemory) -> Self {
        let data = memory.data();
        Self {
            base: core::cell::UnsafeCell::raw_get(data.as_ptr()) as usize,
            len: data.len(),
            shared: true,
        }
    }

    #[cfg(test)]
    pub(super) fn from_test_slice(bytes: &[u8]) -> Self {
        Self {
            base: bytes.as_ptr() as usize,
            len: bytes.len(),
            shared: false,
        }
    }

    #[cfg(test)]
    pub(super) fn from_test_shared(cells: &[core::cell::UnsafeCell<u8>]) -> Self {
        Self {
            base: core::cell::UnsafeCell::raw_get(cells.as_ptr()) as usize,
            len: cells.len(),
            shared: true,
        }
    }
}

/// Atomically copies `dst.len()` bytes from `src` into `dst` using `Relaxed`
/// byte loads.
///
/// # Safety
///
/// `src` must be valid for atomic reads of `dst.len()` bytes for the duration
/// of this call.
#[inline]
unsafe fn atomic_read_bytes(src: *const u8, dst: &mut [u8]) {
    for (index, byte) in dst.iter_mut().enumerate() {
        let slot = src.wrapping_add(index).cast_mut();
        // SAFETY: `slot` points to a live, resident byte in `SharedMemory`;
        // `AtomicU8` has the same size and alignment as `u8`.
        let atomic = unsafe { core::sync::atomic::AtomicU8::from_ptr(slot) };
        *byte = atomic.load(core::sync::atomic::Ordering::Relaxed);
    }
}

/// Atomically copies `src` into `dst[..src.len()]` using `Relaxed` byte
/// stores.
///
/// # Safety
///
/// `dst` must be valid for atomic writes of `src.len()` bytes for the duration
/// of this call.
#[inline]
unsafe fn atomic_write_bytes(dst: *mut u8, src: &[u8]) {
    for (index, &byte) in src.iter().enumerate() {
        let slot = dst.wrapping_add(index);
        // SAFETY: `slot` points to a live, resident byte in `SharedMemory`;
        // `AtomicU8` has the same size and alignment as `u8`.
        let atomic = unsafe { core::sync::atomic::AtomicU8::from_ptr(slot) };
        atomic.store(byte, core::sync::atomic::Ordering::Relaxed);
    }
}

/// Atomically loads a little-endian `u32` word at `src` with `SeqCst`
/// ordering. Uses a single 32-bit `AtomicU32` load when `src` is 4-byte
/// aligned, falling back to fenced atomic byte loads when unaligned.
///
/// # Safety
///
/// `src` must be valid for atomic reads of 4 bytes for the duration of this
/// call.
#[inline]
unsafe fn atomic_load_u32_seq_cst(src: *const u8) -> u32 {
    let word_ptr = src.cast::<u32>().cast_mut();
    if word_ptr.is_aligned() {
        // SAFETY: `word_ptr` is 4-byte aligned and valid for atomic 32-bit reads.
        let atomic = unsafe { core::sync::atomic::AtomicU32::from_ptr(word_ptr) };
        u32::from_le(atomic.load(core::sync::atomic::Ordering::SeqCst))
    } else {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        let mut bytes = [0_u8; 4];
        // SAFETY: `src` is valid for atomic reads of 4 bytes.
        unsafe { atomic_read_bytes(src, &mut bytes) };
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        u32::from_le_bytes(bytes)
    }
}

/// Copies `dst.len()` bytes from a validated, resident guest address `src`.
///
/// # Safety
///
/// `src` must point to at least `dst.len()` mapped, resident guest bytes.
/// When `shared` is `false`, no other thread may concurrently mutate those
/// bytes.
#[inline]
unsafe fn copy_from_guest(src: *const u8, dst: &mut [u8], shared: bool) {
    if dst.is_empty() {
        return;
    }
    if shared {
        // SAFETY: caller guarantees `src` is valid for atomic reads of `dst.len()` bytes.
        unsafe { atomic_read_bytes(src, dst) };
    } else {
        // SAFETY: caller guarantees `src` is exclusively readable and disjoint from `dst`.
        unsafe { core::ptr::copy_nonoverlapping(src, dst.as_mut_ptr(), dst.len()) };
    }
}

/// Copies `src` into a validated, resident guest address `dst`.
///
/// # Safety
///
/// `dst` must point to at least `src.len()` mapped, resident guest bytes.
/// When `shared` is `false`, no other thread may concurrently access those
/// bytes.
#[inline]
unsafe fn copy_to_guest(dst: *mut u8, src: &[u8], shared: bool) {
    if src.is_empty() {
        return;
    }
    if shared {
        // SAFETY: caller guarantees `dst` is valid for atomic writes of `src.len()` bytes.
        unsafe { atomic_write_bytes(dst, src) };
    } else {
        // SAFETY: caller guarantees `dst` is exclusively writable and disjoint from `src`.
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len()) };
    }
}

/// A validated, resident source span inside guest linear memory that can be
/// read synchronously without forming `&[u8]` over shared memory.
pub(super) struct GuestReadSlot<'a> {
    start: *const u8,
    len: usize,
    shared: bool,
    _borrow: core::marker::PhantomData<&'a ()>,
}

impl GuestReadSlot<'_> {
    pub(super) fn read_at(&self, offset: usize, dst: &mut [u8]) {
        let end = offset
            .checked_add(dst.len())
            .expect("guest read slot offset overflow");
        assert!(
            end <= self.len,
            "guest read slot read {offset}..{end} exceeds slot length {}",
            self.len
        );
        if dst.is_empty() {
            return;
        }
        // SAFETY: `offset + dst.len() <= self.len` inside the validated, resident span.
        let src = unsafe { self.start.add(offset) };
        // SAFETY: `src` points to `dst.len()` resident guest bytes; `copy_from_guest`
        // uses atomic loads when `self.shared` is true.
        unsafe { copy_from_guest(src, dst, self.shared) };
    }
}

/// A validated, resident destination span inside guest linear memory that can
/// be written synchronously without forming `&mut [u8]` over shared memory.
pub(super) struct GuestWriteSlot<'a> {
    start: *mut u8,
    len: usize,
    shared: bool,
    _borrow: core::marker::PhantomData<&'a ()>,
}

impl GuestWriteSlot<'_> {
    pub(super) fn write_at(&mut self, offset: usize, bytes: &[u8]) {
        let end = offset
            .checked_add(bytes.len())
            .expect("guest write slot offset overflow");
        assert!(
            end <= self.len,
            "guest write slot write {offset}..{end} exceeds slot length {}",
            self.len
        );
        if bytes.is_empty() {
            return;
        }
        // SAFETY: `offset + bytes.len() <= self.len` inside the validated, resident span.
        let dst = unsafe { self.start.add(offset) };
        // SAFETY: `dst` points to `bytes.len()` resident guest bytes; `copy_to_guest`
        // uses atomic stores when `self.shared` is true.
        unsafe { copy_to_guest(dst, bytes, self.shared) };
    }

    pub(super) fn write_all(&mut self, bytes: &[u8]) {
        assert_eq!(
            bytes.len(),
            self.len,
            "write_all length {} must match guest slot length {}",
            bytes.len(),
            self.len
        );
        self.write_at(0, bytes);
    }
}

/// A guest's linear memory as an async host function reaches it.
///
/// An async host function is polled inside its fiber's `block_on`, which
/// holds the fiber's blocking context, so a swapped-out page it touched
/// could not be faulted in where it stands. This type therefore offers no
/// view of the memory that outlives a check: the only way to its bytes
/// is [`Self::read`] or [`Self::write`], each of which finds every page
/// of the range present and runs its synchronous closure in that same
/// poll (`GuestResidency::with_present`). A copy after an await is a new
/// call, with a check of its own.
///
/// What a synchronous host call holds is [`Preview1Memory`]: its fiber's
/// blocking context is free, so a fault there is served in place.
pub(super) struct Preview1AsyncMemory {
    memory: Preview1Memory,
    /// `None` on a machine that cannot swap, where every page is present.
    residency: Option<GuestResidency>,
}

/// Why an async host function could not reach guest bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub(super) enum GuestAccessError {
    /// The range is not inside the guest's linear memory: the guest's
    /// mistake, answered with `EFAULT`.
    #[error("the range is not inside the guest's linear memory")]
    OutOfBounds,
    /// A page of the range is gone and could not be read back: the
    /// guest's memory is lost, and the guest traps.
    #[error("a page of the range could not be swapped back in: {0}")]
    Swap(#[from] SwapFaultError),
}

/// What ends an async host call before it reaches its own result: the
/// errno it answers the guest with, or the loss of a guest page that traps
/// the guest.
///
/// A guest address out of bounds is the errno `EFAULT`, which is what
/// converting a [`GuestAccessError`] gives, so a body reaches guest memory
/// with `?` and answers every other failure with the errno it computed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum P1Stop {
    Errno(i32),
    Trap(SwapFaultError),
}

impl From<i32> for P1Stop {
    fn from(errno: i32) -> Self {
        Self::Errno(errno)
    }
}

impl From<GuestAccessError> for P1Stop {
    fn from(error: GuestAccessError) -> Self {
        match error {
            GuestAccessError::OutOfBounds => Self::Errno(p1::errno::FAULT),
            GuestAccessError::Swap(error) => Self::Trap(error),
        }
    }
}

/// The result an async host function hands the runtime for its body's
/// answer: the errno, or a trap for the guest whose page was lost.
pub(super) fn p1_reply(answer: Result<i32, P1Stop>) -> wasmtime::Result<i32> {
    match answer {
        Ok(errno) | Err(P1Stop::Errno(errno)) => Ok(errno),
        Err(P1Stop::Trap(error)) => Err(wasmtime::Error::new(error)),
    }
}

/// Runs `access` during one turn of the store that owns the memory it
/// reaches, for a kernel path that reaches guest memory between the
/// guest's calls: the WASIX asyncify driver and the compiler plugin's
/// request and response.
///
/// Between calls the instance is off every processor, so swap may take
/// any of its pages, and a check found true there would not hold for the
/// copy that follows it. Inside `turns.drive` the instance is on a
/// processor for each poll, which is what keeps a page present from the
/// accessor's check to its copy (`crate::memory::swap`). A lost page is
/// reported the way a host call's trap over one is; a stop or kill the
/// turn meets is the drive's own error.
pub(super) async fn in_guest_turn<CpuImpl, RuntimeStateImpl, Epilogue, Value>(
    turns: crate::component::GuestTurns<CpuImpl, RuntimeStateImpl, Epilogue>,
    access: impl Future<Output = Result<Value, GuestAccessError>>,
) -> Result<Value, ProgramExecError>
where
    CpuImpl: Cpu + Clone,
    RuntimeStateImpl: crate::ComponentRuntimeState,
    Epilogue: crate::component::TurnEpilogue<RuntimeStateImpl, wasmtime::Error>,
{
    let driven = turns
        .drive(async { Ok::<_, wasmtime::Error>(access.await) })
        .await
        .map_err(map_program_runtime_error)?;
    driven.map_err(|error| match error {
        GuestAccessError::OutOfBounds => ProgramExecError {
            kind: ProgramExecErrorKind::InvalidBinary,
            detail: ProgramExecErrorDetail::GuestMemoryAccessOutOfBounds,
        },
        GuestAccessError::Swap(error) => map_program_runtime_error(wasmtime::Error::new(error)),
    })
}

impl Preview1AsyncMemory {
    pub(super) fn new(memory: Preview1Memory) -> Self {
        Self {
            memory,
            residency: GuestResidency::installed(),
        }
    }

    /// The linear memory `store`'s guest exports, or the shared memory its
    /// store imported when it exports none.
    pub(super) fn of_store<CpuImpl, Net, StorageImpl, VsockImpl>(
        store: &mut wasmtime::Store<Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    ) -> Result<Self, ProgramExecError>
    where
        CpuImpl: Cpu + Clone,
        Net: ComponentHostNetwork,
        StorageImpl: crate::Storage,
        VsockImpl: crate::ComponentVsockService,
    {
        p1_memory_from_store(store)
            .map(Self::new)
            .ok_or(ProgramExecError {
                kind: ProgramExecErrorKind::InvalidBinary,
                detail: ProgramExecErrorDetail::GuestMemoryAccessOutOfBounds,
            })
    }

    /// `memory` at its current size.
    pub(super) fn of_shared(memory: &SharedMemory) -> Self {
        Self::new(Preview1Memory::of_shared(memory))
    }

    /// The length of the guest's linear memory.
    pub(super) fn len(&self) -> usize {
        self.memory.len
    }

    /// The `N` guest bytes at `ptr`.
    pub(super) async fn read_array<const N: usize>(
        &self,
        ptr: GuestAddress,
    ) -> Result<[u8; N], GuestAccessError> {
        let mut array = [0_u8; N];
        self.read_into(ptr, &mut array).await?;
        Ok(array)
    }

    pub(super) async fn read_u8(&self, ptr: GuestAddress) -> Result<u8, GuestAccessError> {
        Ok(self.read_array::<1>(ptr).await?[0])
    }

    pub(super) async fn read_u16(&self, ptr: GuestAddress) -> Result<u16, GuestAccessError> {
        self.read_array(ptr).await.map(u16::from_le_bytes)
    }

    pub(super) async fn read_u32(&self, ptr: GuestAddress) -> Result<u32, GuestAccessError> {
        self.read_array(ptr).await.map(u32::from_le_bytes)
    }

    pub(super) async fn read_u64(&self, ptr: GuestAddress) -> Result<u64, GuestAccessError> {
        self.read_array(ptr).await.map(u64::from_le_bytes)
    }

    /// An owned copy of the `len` guest bytes at `ptr`. The range is
    /// checked against linear memory before anything is allocated for it.
    pub(super) async fn read_bytes(
        &self,
        ptr: GuestAddress,
        len: usize,
    ) -> Result<Vec<u8>, GuestAccessError> {
        self.check_bounds(ptr, len)?;
        let mut out = vec![0_u8; len];
        self.read_into(ptr, &mut out).await?;
        Ok(out)
    }

    /// The UTF-8 string of `len` bytes at `ptr`. A range outside linear
    /// memory and bytes that are not UTF-8 are both `EFAULT`.
    pub(super) async fn read_path(&self, ptr: GuestAddress, len: u32) -> Result<String, P1Stop> {
        let bytes = self.read_bytes(ptr, len as usize).await?;
        String::from_utf8(bytes).map_err(|_| P1Stop::Errno(p1::errno::FAULT))
    }

    /// Copies `bytes` to the guest at `ptr`.
    pub(super) async fn write_bytes(
        &self,
        ptr: GuestAddress,
        bytes: &[u8],
    ) -> Result<(), GuestAccessError> {
        self.with_write_slot(ptr, bytes.len(), |mut slot| slot.write_all(bytes))
            .await
    }

    pub(super) async fn write_u8(
        &self,
        ptr: GuestAddress,
        value: u8,
    ) -> Result<(), GuestAccessError> {
        self.write_bytes(ptr, &[value]).await
    }

    pub(super) async fn write_u16(
        &self,
        ptr: GuestAddress,
        value: u16,
    ) -> Result<(), GuestAccessError> {
        self.write_bytes(ptr, &value.to_le_bytes()).await
    }

    pub(super) async fn write_u32(
        &self,
        ptr: GuestAddress,
        value: u32,
    ) -> Result<(), GuestAccessError> {
        self.write_bytes(ptr, &value.to_le_bytes()).await
    }

    pub(super) async fn write_u64(
        &self,
        ptr: GuestAddress,
        value: u64,
    ) -> Result<(), GuestAccessError> {
        self.write_bytes(ptr, &value.to_le_bytes()).await
    }

    /// Scatters `bytes` over the buffers `iovs` name, in order, each as
    /// far as `bytes` reaches, and writes how many went to `written_out`.
    /// A buffer is brought in before it is written, so a swapped-out one
    /// waits for its page; the buffers already written stand if a later
    /// one is out of bounds.
    pub(super) async fn write_iovs_from_bytes(
        &self,
        iovs: &[(u32, u32)],
        bytes: &[u8],
        written_out: GuestAddress,
    ) -> Result<(), P1Stop> {
        let mut copied = 0usize;
        for &(ptr, len) in iovs {
            if copied >= bytes.len() {
                break;
            }
            let len = (len as usize).min(bytes.len() - copied);
            self.write_bytes(GuestAddress::wasm32(ptr), &bytes[copied..copied + len])
                .await?;
            copied += len;
        }
        let copied = u32::try_from(copied).map_err(|_| P1Stop::Errno(p1::errno::OVERFLOW))?;
        Ok(self.write_u32(written_out, copied).await?)
    }

    /// The spans of linear memory `iovs` name, each checked to lie inside
    /// it, for a receive that copies straight into them.
    pub(super) fn iov_ranges(
        &self,
        iovs: &[(u32, u32)],
    ) -> Result<Preview1IovRanges, GuestAccessError> {
        iovs.iter()
            .map(|&(ptr, len)| {
                let len = len as usize;
                let start =
                    p1_checked_guest_array(self.memory.len, GuestAddress::wasm32(ptr), len, 1)
                        .map_err(|_| GuestAccessError::OutOfBounds)?;
                Ok((start, len))
            })
            .collect::<Result<_, _>>()
            .map(Preview1IovRanges)
    }

    /// A buffer over `ranges` that the TCP stack copies received bytes
    /// straight into, each page checked present in the step that writes
    /// it (see [`RegisteredTcpReadBuffer`]).
    pub(super) fn tcp_receive_buffer<'a>(
        &self,
        ranges: &'a Preview1IovRanges,
    ) -> RegisteredTcpReadBuffer<'a> {
        // SAFETY: `iov_ranges` checked every span against this linear
        // memory, which never moves or shrinks while the instance lives;
        // `self.memory.shared` selects atomic byte stores when concurrent
        // Wasm threads may access this memory.
        unsafe {
            RegisteredTcpReadBuffer::new(
                self.memory.base,
                &ranges.0,
                self.residency,
                self.memory.shared,
            )
        }
    }

    /// Copies `dst.len()` guest bytes at `ptr` into `dst` once every page is
    /// present, using atomic loads when backed by `SharedMemory`.
    pub(super) async fn read_into(
        &self,
        ptr: GuestAddress,
        dst: &mut [u8],
    ) -> Result<(), GuestAccessError> {
        self.with_read_slot(ptr, dst.len(), |slot| slot.read_at(0, dst))
            .await
    }

    /// Runs `access` with a validated [`GuestReadSlot`] over `len` guest bytes
    /// at `ptr` in the poll that found every page present.
    pub(super) async fn with_read_slot<R>(
        &self,
        ptr: GuestAddress,
        len: usize,
        access: impl FnOnce(GuestReadSlot<'_>) -> R,
    ) -> Result<R, GuestAccessError> {
        let start = self.checked_host_address(ptr, len)?;
        let shared = self.memory.shared;
        self.present(start, len, || {
            access(GuestReadSlot {
                start: start as *const u8,
                len,
                shared,
                _borrow: core::marker::PhantomData,
            })
        })
        .await
    }

    /// Runs `access` with a validated [`GuestWriteSlot`] over `len` guest
    /// bytes at `ptr` in the poll that found every page present.
    pub(super) async fn with_write_slot<R>(
        &self,
        ptr: GuestAddress,
        len: usize,
        access: impl FnOnce(GuestWriteSlot<'_>) -> R,
    ) -> Result<R, GuestAccessError> {
        let start = self.checked_host_address(ptr, len)?;
        let shared = self.memory.shared;
        self.present(start, len, || {
            access(GuestWriteSlot {
                start: start as *mut u8,
                len,
                shared,
                _borrow: core::marker::PhantomData,
            })
        })
        .await
    }

    /// Runs `arm` and then loads the `u32` futex word at `ptr` in the poll
    /// that found its page present. When backed by `SharedMemory`, uses a
    /// `SeqCst` atomic load so concurrent Wasm threads cannot trigger a data
    /// race or aliasing violation.
    pub(super) async fn load_u32_armed<Armed>(
        &self,
        ptr: GuestAddress,
        arm: impl FnOnce() -> Armed,
    ) -> Result<(Armed, u32), GuestAccessError> {
        let start = self.checked_host_address(ptr, 4)?;
        let shared = self.memory.shared;
        self.present(start, 4, || {
            let armed = arm();
            let word = if shared {
                // SAFETY: `start..start + 4` is validated and resident in this poll.
                unsafe { atomic_load_u32_seq_cst(start as *const u8) }
            } else {
                let mut bytes = [0_u8; 4];
                // SAFETY: `start..start + 4` is validated, resident, and exclusive.
                unsafe { copy_from_guest(start as *const u8, &mut bytes, false) };
                u32::from_le_bytes(bytes)
            };
            (armed, word)
        })
        .await
    }

    /// Lets a synchronous producer fill up to `len` bytes into a Rust
    /// `&mut [u8]` slice and writes the produced prefix to guest memory at
    /// `ptr`. On exclusive memory this passes the guest slice directly
    /// (zero-copy); on `SharedMemory` it stages through a bounded buffer and
    /// commits the produced bytes with atomic stores, never forming `&mut [u8]`
    /// over shared guest memory.
    pub(super) async fn write_into_slice_or_staged<R>(
        &self,
        ptr: GuestAddress,
        len: usize,
        produce: impl FnOnce(&mut [u8]) -> (usize, R),
    ) -> Result<R, GuestAccessError> {
        let start = self.checked_host_address(ptr, len)?;
        let shared = self.memory.shared;
        self.present(start, len, || {
            if !shared {
                // SAFETY: `checked_host_address` proved the range lies inside
                // exclusive guest linear memory, `present` verified residency
                // in this poll, and the owning store is suspended here.
                let dst = unsafe { core::slice::from_raw_parts_mut(start as *mut u8, len) };
                return produce(dst).1;
            }
            if len <= CAPTURE_PAGE_BYTES {
                let mut stack = [0_u8; CAPTURE_PAGE_BYTES];
                let (written, result) = produce(&mut stack[..len]);
                assert!(
                    written <= len,
                    "producer reported {written} bytes into a {len}-byte staging slice"
                );
                // SAFETY: `start..start + written` lies within the validated,
                // resident shared guest range.
                unsafe { atomic_write_bytes(start as *mut u8, &stack[..written]) };
                result
            } else {
                let capped = len.min(GUEST_IO_CHUNK_BYTES);
                let mut staging = vec![0_u8; capped];
                let (written, result) = produce(&mut staging);
                assert!(
                    written <= capped,
                    "producer reported {written} bytes into a {capped}-byte staging slice"
                );
                // SAFETY: `start..start + written` lies within the validated,
                // resident shared guest range.
                unsafe { atomic_write_bytes(start as *mut u8, &staging[..written]) };
                result
            }
        })
        .await
    }

    /// Copies `[0..len)` of this memory into a freshly acquired, exclusively
    /// owned `SharedMemory` (`fork` child) without creating `&[u8]` over a
    /// shared source or losing mutable provenance on the destination.
    pub(super) async fn copy_to_exclusive_shared_memory(
        &self,
        destination: &SharedMemory,
        len: usize,
    ) -> Result<(), GuestAccessError> {
        if len > destination.data_size() {
            return Err(GuestAccessError::OutOfBounds);
        }
        let start = self.checked_host_address(GuestAddress::wasm32(0), len)?;
        let shared = self.memory.shared;
        self.present(start, len, || {
            let dst_base = core::cell::UnsafeCell::raw_get(destination.data().as_ptr());
            if shared {
                let mut buf = [0_u8; CAPTURE_PAGE_BYTES];
                let mut done = 0usize;
                while done < len {
                    let take = CAPTURE_PAGE_BYTES.min(len - done);
                    let src = (start as *const u8).wrapping_add(done);
                    // SAFETY: `src..src + take` is valid for atomic reads.
                    unsafe { atomic_read_bytes(src, &mut buf[..take]) };
                    let dst = dst_base.wrapping_add(done);
                    // SAFETY: `destination` is exclusively owned by this fork and
                    // `done + take <= destination.data_size()`.
                    unsafe {
                        core::ptr::copy_nonoverlapping(buf.as_ptr(), dst, take);
                    }
                    done += take;
                }
            } else if len > 0 {
                // SAFETY: source is exclusive and resident; `destination` is
                // exclusively owned by this fork and disjoint from source.
                unsafe {
                    core::ptr::copy_nonoverlapping(start as *const u8, dst_base, len);
                }
            }
        })
        .await
    }

    /// Runs `access` over a contiguous `&[u8]` slice of `len` guest bytes at
    /// `ptr` in the poll that found every page present.
    ///
    /// # Safety
    ///
    /// When `self` is backed by a `SharedMemory`, the caller must guarantee
    /// that no other thread concurrently mutates `[ptr..ptr + len)` for the
    /// duration of `access` (for example, the trusted compiler plugin after
    /// `compile` has returned and its worker pool is quiescent).
    pub(super) async unsafe fn read_quiescent_slice<R>(
        &self,
        ptr: GuestAddress,
        len: usize,
        access: impl FnOnce(&[u8]) -> R,
    ) -> Result<R, GuestAccessError> {
        let start = self.checked_host_address(ptr, len)?;
        self.present(start, len, || {
            // SAFETY: `checked_host_address` proved the range lies inside
            // guest linear memory, `present` verified residency in this poll,
            // and the caller guarantees no concurrent mutation on shared memory.
            access(unsafe { core::slice::from_raw_parts(start as *const u8, len) })
        })
        .await
    }

    /// Copies the `len` guest bytes at `ptr` into pages charged to
    /// `instance`, faulting in any swapped-out pages first.
    pub(super) async fn capture_window(
        &self,
        pool: &'static UserMemoryPool,
        instance: &crate::RegisteredInstance,
        ptr: GuestAddress,
        len: usize,
    ) -> Result<Result<ChargedPages, PageCaptureError>, GuestAccessError> {
        self.with_read_slot(ptr, len, |slot| {
            capture_from_slot(pool, instance, &slot, len)
        })
        .await
    }

    /// Copies all of linear memory into charged user pages, leaving
    /// all-zero pages as holes, faulting in any swapped-out pages first.
    pub(super) async fn capture_memory_sparse(
        &self,
        pool: &'static UserMemoryPool,
        instance: &crate::RegisteredInstance,
    ) -> Result<Result<ChargedPages, PageCaptureError>, GuestAccessError> {
        let len = self.memory.len;
        self.with_read_slot(GuestAddress::wasm32(0), len, |slot| {
            capture_sparse_from_slot(pool, instance, &slot, len)
        })
        .await
    }

    /// Writes `pages` into guest memory at `ptr`, faulting in any
    /// swapped-out destination pages first.
    pub(super) async fn restore_pages(
        &self,
        pages: &PagedBytes,
        ptr: GuestAddress,
    ) -> Result<(), GuestAccessError> {
        let len = usize::try_from(pages.len()).map_err(|_| GuestAccessError::OutOfBounds)?;
        self.with_write_slot(ptr, len, |mut slot| {
            let mut buf = [0_u8; CAPTURE_PAGE_BYTES];
            let mut done = 0usize;
            while done < len {
                let take = CAPTURE_PAGE_BYTES.min(len - done);
                let copied = pages.read(done as u64, &mut buf[..take]);
                debug_assert_eq!(copied, take, "the pages hold exactly the captured length");
                slot.write_at(done, &buf[..take]);
                done += take;
            }
        })
        .await
    }

    /// Whether the `len` guest bytes at `ptr` lie inside linear memory,
    /// for a call that hands the range on without touching it.
    pub(super) fn check_bounds(
        &self,
        ptr: GuestAddress,
        len: usize,
    ) -> Result<(), GuestAccessError> {
        self.checked_host_address(ptr, len).map(drop)
    }

    /// The host address of the `len` guest bytes at `ptr`, or
    /// [`GuestAccessError::OutOfBounds`].
    fn checked_host_address(
        &self,
        ptr: GuestAddress,
        len: usize,
    ) -> Result<usize, GuestAccessError> {
        let start = p1_checked_guest_array(self.memory.len, ptr, len, 1)
            .map_err(|_| GuestAccessError::OutOfBounds)?;
        let addr = self
            .memory
            .base
            .checked_add(start)
            .ok_or(GuestAccessError::OutOfBounds)?;
        if addr.checked_add(len).is_none() {
            return Err(GuestAccessError::OutOfBounds);
        }
        Ok(addr)
    }

    async fn present<R>(
        &self,
        start: usize,
        len: usize,
        access: impl FnOnce() -> R,
    ) -> Result<R, GuestAccessError> {
        match &self.residency {
            Some(residency) => Ok(residency
                .with_present(VirtRange::new(VirtAddr::new(start), len), access)
                .await?),
            None => Ok(access()),
        }
    }
}

#[cfg(test)]
impl Preview1AsyncMemory {
    /// The accessor over `swap`'s memory, whose pages a test takes out.
    pub(super) fn over_swap(swap: &crate::memory::GuestSwap) -> Self {
        Self {
            memory: Preview1Memory {
                base: swap.base(),
                len: swap.len(),
                shared: false,
            },
            residency: Some(swap.residency()),
        }
    }
}

/// Polls `future` once, the way the executor does when the store's turn
/// comes round, and answers what it returned if it finished.
#[cfg(test)]
pub(super) fn poll_once<F: Future>(future: core::pin::Pin<&mut F>) -> Option<F::Output> {
    match future.poll(&mut Context::from_waker(core::task::Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

/// The page size the swap tests lay guest memory out in.
#[cfg(test)]
pub(super) const TEST_PAGE: usize = crate::memory::GUEST_SWAP_PAGE;

/// `len` bytes of text in Chinese, Japanese and Korean, repeated, for a
/// test that moves guest bytes and checks they arrive whole.
#[cfg(test)]
pub(super) fn cjk_bytes(len: usize) -> Vec<u8> {
    "数据データ데이터".bytes().cycle().take(len).collect()
}

/// The caller's linear memory, as an async host function reaches it.
pub(super) fn p1_async_memory<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
) -> Option<Preview1AsyncMemory>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    p1_memory(caller).map(Preview1AsyncMemory::new)
}

/// The size of a preview1 `iovec`: a `u32` buffer address and a `u32`
/// length (WASI snapshot preview1 `iovec`/`ciovec` layout).
const P1_IOVEC_BYTES: usize = 8;

/// The most iovecs one vectored call takes: POSIX `IOV_MAX` as Linux
/// (`UIO_MAXIOV`) and wasi-libc's `limits.h` define it. A larger count is
/// `EINVAL`, as `readv`/`writev` answer.
pub(super) const P1_IOV_MAX: usize = 1024;

/// How many random bytes one pass of [`p1_fill_random`] draws into its
/// stack buffer: one page of the kernel stack.
pub(super) const P1_RANDOM_CHUNK_BYTES: usize = 4096;

/// Fills the `len` guest bytes at `ptr` from `fill`, a page at a time through
/// a stack buffer. The range is validated against `memory` first, so a
/// length no memory could hold is `EFAULT` and `fill` never runs, and what
/// the call holds does not grow with `len`.
pub(super) fn p1_fill_random(
    memory: Preview1Memory,
    ptr: GuestAddress,
    len: u32,
    mut fill: impl FnMut(&mut [u8]),
) -> i32 {
    let len = len as usize;
    if let Err(errno) = p1_checked_guest_array(memory.len, ptr, len, 1) {
        return errno;
    }
    let mut chunk = [0_u8; P1_RANDOM_CHUNK_BYTES];
    let mut done = 0;
    while done < len {
        let take = (len - done).min(P1_RANDOM_CHUNK_BYTES);
        fill(&mut chunk[..take]);
        let status = preview1_write_memory(memory, ptr.offset(done as u64), &chunk[..take]);
        if status != p1::errno::SUCCESS {
            return status;
        }
        done += take;
    }
    p1::errno::SUCCESS
}

/// The offset of the `count` elements of `element` bytes each that start at
/// `ptr`, or `EFAULT` when they do not lie wholly inside the `memory_len`
/// bytes of the caller's linear memory.
///
/// Every host call that sizes anything from a guest count or length passes
/// it through here first, so a length no memory could hold is refused
/// before a kernel allocation is made for it.
pub(super) fn p1_checked_guest_array(
    memory_len: usize,
    ptr: GuestAddress,
    count: usize,
    element: usize,
) -> Result<usize, i32> {
    let start = usize::try_from(ptr.raw()).map_err(|_| p1::errno::FAULT)?;
    let len = count.checked_mul(element).ok_or(p1::errno::FAULT)?;
    let end = start.checked_add(len).ok_or(p1::errno::FAULT)?;
    if end > memory_len {
        return Err(p1::errno::FAULT);
    }
    Ok(start)
}

pub(super) fn take_preview1_carry(carry: &mut Bytes, max_bytes: usize) -> Bytes {
    if carry.len() <= max_bytes {
        core::mem::take(carry)
    } else {
        carry.split_to(max_bytes)
    }
}

pub(super) fn p1_read_path<T>(
    caller: &mut Caller<'_, T>,
    memory: Preview1Memory,
    path: GuestAddress,
    path_len: u32,
) -> Result<String, ProgramExecError> {
    p1_read_memory(caller, memory, path, path_len as usize).and_then(|bytes| {
        String::from_utf8(bytes).map_err(|_| ProgramExecError {
            kind: ProgramExecErrorKind::InvalidPath,
            detail: ProgramExecErrorDetail::InvalidProgramPathEncoding,
        })
    })
}

pub(super) fn nul_terminated_list_size<'a>(
    mut values: impl Iterator<Item = &'a str>,
) -> Option<u32> {
    values.try_fold(0u32, |acc, value| {
        let len = u32::try_from(value.len()).ok()?;
        acc.checked_add(len)?.checked_add(1)
    })
}

pub(super) fn p1_write_string_array<'a, CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
    pointers: GuestAddress,
    buffer: GuestAddress,
    values: impl Iterator<Item = &'a str>,
) -> i32
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    let Some(memory) = p1_memory(caller) else {
        return p1::errno::FAULT;
    };
    let mut current = buffer;
    let mut status = p1::errno::SUCCESS;
    for (index, value) in values.enumerate() {
        let pointer = pointers.offset(index as u64 * 4);
        // The guest pointer table holds 32-bit addresses; an address past the
        // 32-bit guest space is unrepresentable and faults.
        let Ok(string_address) = u32::try_from(current.raw()) else {
            return p1::errno::FAULT;
        };
        status = status.max(p1_write_u32(caller, memory, pointer, string_address));
        status = status.max(p1_write_memory(caller, memory, current, value.as_bytes()));
        let terminator = current.offset(value.len() as u64);
        status = status.max(p1_write_u8(caller, memory, terminator, 0));
        current = terminator.offset(1);
    }
    status
}

pub(super) fn p1_memory<CpuImpl, Net, StorageImpl, VsockImpl>(
    caller: &mut Caller<'_, Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
) -> Option<Preview1Memory>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    if let Some(export) = p1_caller_export(caller, "memory") {
        match export {
            wasmtime::Extern::Memory(memory) => {
                // Use `data_mut` so the derived base pointer carries writable provenance.
                let data = memory.data_mut(&mut *caller);
                return Some(Preview1Memory::exclusive_mut(data));
            }
            wasmtime::Extern::SharedMemory(shared_memory) => {
                return Some(Preview1Memory::of_shared(&shared_memory));
            }
            _ => {}
        }
    }
    let shared_memory = caller.data().imported_memory.as_ref()?;
    Some(Preview1Memory::of_shared(shared_memory))
}

pub(super) fn p1_memory_from_store<CpuImpl, Net, StorageImpl, VsockImpl>(
    store: &mut wasmtime::Store<Preview1ProgramStore<CpuImpl, Net, StorageImpl, VsockImpl>>,
) -> Option<Preview1Memory>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    if let Some(export) = p1_store_export(store, "memory") {
        match export {
            wasmtime::Extern::Memory(memory) => {
                // Use `data_mut` so the derived base pointer carries writable provenance.
                let data = memory.data_mut(&mut *store);
                return Some(Preview1Memory::exclusive_mut(data));
            }
            wasmtime::Extern::SharedMemory(shared_memory) => {
                return Some(Preview1Memory::of_shared(&shared_memory));
            }
            _ => {}
        }
    }
    let shared_memory = store.data().imported_memory.as_ref()?;
    Some(Preview1Memory::of_shared(shared_memory))
}

pub(super) fn preview1_read_memory(
    memory: Preview1Memory,
    ptr: GuestAddress,
    len: usize,
) -> Result<Vec<u8>, ProgramExecError> {
    let mut out = vec![0_u8; len];
    preview1_read_memory_into(memory, ptr, &mut out)?;
    Ok(out)
}

/// Bytes in one user-pool frame: the unit a page capture is charged in.
const CAPTURE_PAGE_BYTES: usize = helios_hal::pmm::PhysFrame::SIZE;

/// A page of zeros, which a snapshot compares a source page against to
/// leave it a hole.
const ZERO_PAGE: [u8; CAPTURE_PAGE_BYTES] = [0; CAPTURE_PAGE_BYTES];

/// Guest bytes copied into user-pool frames and charged to the instance
/// that asked for the copy.
///
/// # Concurrency
///
/// - Until it is shared, a `ChargedPages` has one owner: the task driving
///   the store that captured it. That owner may still patch it with
///   [`Self::patch`].
/// - Once it is wrapped in a [`SharedPages`], nothing writes it. Any
///   number of processors read it through `&self` with no
///   synchronisation (a [`PagedBytes`] read walks the tree and copies), which
///   is what lets a stored checkpoint, an in-flight rewind and a fork
///   child hold one copy.
/// - The last holder to drop it, on whichever processor that is, frees
///   the frames on that processor and, after them, releases the charge,
///   so the bytes leave the capturing instance's footprint when the
///   frames go back to the pool. The charge holds the instance's registry
///   entry, so it never outlives it.
pub(super) struct ChargedPages {
    pub(super) data: PagedBytes,
    pub(super) charge: crate::UserMemoryCharge,
}

/// A captured copy several holders read and none writes.
pub(super) type SharedPages = triomphe::Arc<ChargedPages>;

impl ChargedPages {
    /// Charges `instance` for every frame `data` holds, index nodes
    /// included: a kill of the instance returns them all.
    fn new(data: PagedBytes, instance: &crate::RegisteredInstance) -> Self {
        let charge = instance.charge_user_memory(data.frames() * CAPTURE_PAGE_BYTES as u64);
        Self { data, charge }
    }

    /// Overwrites `bytes.len()` bytes at `at`, which must lie inside a page
    /// this copy already holds, so the write takes no frame. Only before the
    /// copy is shared.
    pub(super) fn patch(&mut self, pool: &'static UserMemoryPool, at: u64, bytes: &[u8]) {
        let end = at + bytes.len() as u64;
        let mut frames = FrameReservation::take(pool, self.data.frames_to_commit(at..end))
            .expect("an empty reservation is always granted");
        debug_assert_eq!(
            frames.available(),
            0,
            "a patch lies inside pages already captured"
        );
        let mut done = 0;
        self.data.write(at, bytes.len(), &mut frames, |run| {
            run.copy_from_slice(&bytes[done..done + run.len()]);
            done += run.len();
        });
    }
}

/// Why guest bytes were not captured into pages.
#[derive(Debug, Error)]
pub(super) enum PageCaptureError {
    /// The range is not inside the guest's memory.
    #[cfg(test)]
    #[error("the captured range lies outside guest memory: {0}")]
    OutOfBounds(ProgramExecError),
    /// The user pool refused the frames. Nothing is held: what the
    /// capture had taken is back in the pool.
    #[error("the user pool could not hold {requested_bytes} bytes of captured pages: {source}")]
    OutOfMemory {
        /// What the capture needed when the pool refused: the OOM request
        /// for the pool, so the killer covers the whole footprint.
        requested_bytes: u64,
        #[source]
        source: crate::FrameShortage,
    },
}

/// Copies `len` bytes from `slot` into pages charged to `instance`, whole and
/// in order, without forming `&[u8]` over shared guest memory.
fn capture_from_slot(
    pool: &'static UserMemoryPool,
    instance: &crate::RegisteredInstance,
    slot: &GuestReadSlot<'_>,
    len: usize,
) -> Result<ChargedPages, PageCaptureError> {
    let mut data = PagedBytes::new(pool);
    let needed = data.frames_to_commit(0..len as u64);
    let mut frames =
        FrameReservation::take(pool, needed).map_err(|source| PageCaptureError::OutOfMemory {
            requested_bytes: needed * CAPTURE_PAGE_BYTES as u64,
            source,
        })?;
    let mut done = 0;
    data.write(0, len, &mut frames, |run| {
        // Every byte of the run, because a whole page arrives from the
        // pool uninitialised: the runs are consecutive and sum to `len`.
        slot.read_at(done, run);
        done += run.len();
    });
    debug_assert_eq!(done, len, "the runs cover the whole window");
    Ok(ChargedPages::new(data, instance))
}

/// Copies `len` bytes from `slot` into pages charged to `instance`, page by
/// page, leaving every all-zero page a hole, without forming `&[u8]` over
/// shared guest memory.
fn capture_sparse_from_slot(
    pool: &'static UserMemoryPool,
    instance: &crate::RegisteredInstance,
    slot: &GuestReadSlot<'_>,
    len: usize,
) -> Result<ChargedPages, PageCaptureError> {
    let mut data = PagedBytes::new(pool);
    let mut page_buf = [0_u8; CAPTURE_PAGE_BYTES];
    let mut at = 0;
    while at < len {
        let run = CAPTURE_PAGE_BYTES.min(len - at);
        let page = &mut page_buf[..run];
        slot.read_at(at, page);
        if page != &ZERO_PAGE[..run] {
            let range = at as u64..(at + run) as u64;
            let needed = data.frames_to_commit(range);
            let mut frames = FrameReservation::take(pool, needed).map_err(|shortage| {
                PageCaptureError::OutOfMemory {
                    requested_bytes: (data.frames() + needed) * CAPTURE_PAGE_BYTES as u64,
                    source: shortage,
                }
            })?;
            let mut done = 0;
            data.write(at as u64, run, &mut frames, |chunk| {
                // Every byte of the chunk, as in `capture_from_slot`.
                chunk.copy_from_slice(&page[done..done + chunk.len()]);
                done += chunk.len();
            });
        }
        at += run;
    }
    drop(data.set_len(len as u64));
    Ok(ChargedPages::new(data, instance))
}

/// Copies the `len` guest bytes at `ptr` into pages charged to
/// `instance`, whole and in order: a stack window.
///
/// The frames are reserved first, so a shortfall answers with nothing
/// copied and nothing held.
#[cfg(test)]
pub(super) fn capture_window(
    pool: &'static UserMemoryPool,
    instance: &crate::RegisteredInstance,
    memory: Preview1Memory,
    ptr: GuestAddress,
    len: usize,
) -> Result<ChargedPages, PageCaptureError> {
    let start = preview1_memory_start(memory, ptr, len).map_err(PageCaptureError::OutOfBounds)?;
    let start_addr = memory
        .base
        .checked_add(start)
        .ok_or(PageCaptureError::OutOfBounds(ProgramExecError {
            kind: ProgramExecErrorKind::InvalidBinary,
            detail: ProgramExecErrorDetail::GuestMemoryAccessOverflow,
        }))?;
    let slot = GuestReadSlot {
        start: start_addr as *const u8,
        len,
        shared: memory.shared,
        _borrow: core::marker::PhantomData,
    };
    capture_from_slot(pool, instance, &slot, len)
}

/// Copies all of `memory` into pages charged to `instance`, page by page,
/// leaving every all-zero page a hole.
///
/// Each non-zero page reserves what it needs just before it is copied, so
/// the frames held are those of the non-zero pages and their index, and a
/// shortfall at any page drops what was taken so far and answers with
/// nothing held. The length is the memory's, so holes read back as zeros.
#[cfg(test)]
pub(super) fn capture_memory_sparse(
    pool: &'static UserMemoryPool,
    instance: &crate::RegisteredInstance,
    memory: Preview1Memory,
) -> Result<ChargedPages, PageCaptureError> {
    let slot = GuestReadSlot {
        start: memory.base as *const u8,
        len: memory.len,
        shared: memory.shared,
        _borrow: core::marker::PhantomData,
    };
    capture_sparse_from_slot(pool, instance, &slot, memory.len)
}

/// Writes `pages` into guest memory at `ptr`, page runs straight from the
/// frames into the destination: no intermediate buffer holds them.
#[cfg(test)]
pub(super) fn restore_pages(
    pages: &PagedBytes,
    memory: Preview1Memory,
    ptr: GuestAddress,
) -> Result<(), ProgramExecError> {
    let len = usize::try_from(pages.len()).map_err(|_| ProgramExecError {
        kind: ProgramExecErrorKind::InvalidBinary,
        detail: ProgramExecErrorDetail::GuestMemoryAccessOverflow,
    })?;
    let start = preview1_memory_start(memory, ptr, len)?;
    let start_addr = memory.base.checked_add(start).ok_or(ProgramExecError {
        kind: ProgramExecErrorKind::InvalidBinary,
        detail: ProgramExecErrorDetail::GuestMemoryAccessOverflow,
    })?;
    let mut slot = GuestWriteSlot {
        start: start_addr as *mut u8,
        len,
        shared: memory.shared,
        _borrow: core::marker::PhantomData,
    };
    let mut buf = [0_u8; CAPTURE_PAGE_BYTES];
    let mut done = 0usize;
    while done < len {
        let take = CAPTURE_PAGE_BYTES.min(len - done);
        let copied = pages.read(done as u64, &mut buf[..take]);
        debug_assert_eq!(copied, take, "the pages hold exactly the captured length");
        slot.write_at(done, &buf[..take]);
        done += take;
    }
    Ok(())
}

pub(super) fn preview1_read_memory_into(
    memory: Preview1Memory,
    ptr: GuestAddress,
    bytes: &mut [u8],
) -> Result<(), ProgramExecError> {
    let start = preview1_memory_start(memory, ptr, bytes.len())?;
    let start_addr = memory.base.checked_add(start).ok_or(ProgramExecError {
        kind: ProgramExecErrorKind::InvalidBinary,
        detail: ProgramExecErrorDetail::GuestMemoryAccessOverflow,
    })?;
    // SAFETY: `preview1_memory_start` proved `start..start + bytes.len()` lies
    // inside the guest memory view; `copy_from_guest` uses atomic loads when
    // `memory.shared` is true.
    unsafe {
        copy_from_guest(start_addr as *const u8, bytes, memory.shared);
    }
    Ok(())
}

pub(super) fn preview1_memory_start(
    memory: Preview1Memory,
    ptr: GuestAddress,
    len: usize,
) -> Result<usize, ProgramExecError> {
    let overflow = || ProgramExecError {
        kind: ProgramExecErrorKind::InvalidBinary,
        detail: ProgramExecErrorDetail::GuestMemoryAccessOverflow,
    };
    let start = usize::try_from(ptr.raw()).map_err(|_| overflow())?;
    let end = start.checked_add(len).ok_or_else(overflow)?;
    if end > memory.len {
        return Err(ProgramExecError {
            kind: ProgramExecErrorKind::InvalidBinary,
            detail: ProgramExecErrorDetail::GuestMemoryAccessOutOfBounds,
        });
    }
    Ok(start)
}

pub(super) fn preview1_write_memory(
    memory: Preview1Memory,
    ptr: GuestAddress,
    bytes: &[u8],
) -> i32 {
    let Ok(start) = usize::try_from(ptr.raw()) else {
        return p1::errno::FAULT;
    };
    let Some(end) = start.checked_add(bytes.len()) else {
        return p1::errno::FAULT;
    };
    if end > memory.len {
        return p1::errno::FAULT;
    }
    let Some(start_addr) = memory.base.checked_add(start) else {
        return p1::errno::FAULT;
    };
    // SAFETY: the bounds check above proves the destination range lies inside
    // the guest memory view; `copy_to_guest` uses atomic stores when
    // `memory.shared` is true.
    unsafe {
        copy_to_guest(start_addr as *mut u8, bytes, memory.shared);
    }
    p1::errno::SUCCESS
}

pub(super) fn preview1_write_u32(memory: Preview1Memory, ptr: GuestAddress, value: u32) -> i32 {
    preview1_write_memory(memory, ptr, &value.to_le_bytes())
}

// Preview1 socket/file profiles charge iov decoding separately from payload
// copy. Keep length accounting in the guest-table decode pass so hot read and
// recv syscalls do not rescan the same SmallVec before touching the real I/O
// path.
pub(super) async fn p1_read_iovs_with_byte_len(
    memory: &Preview1AsyncMemory,
    iovs: GuestAddress,
    iovs_len: u32,
) -> Result<Preview1IovLayout, P1Stop> {
    // An iovec count above `IOV_MAX` is refused before the array is read,
    // and the array and every buffer it names must lie in linear memory
    // before anything is collected for them.
    if iovs_len as usize > P1_IOV_MAX {
        return Err(P1Stop::Errno(p1::errno::INVAL));
    }
    let memory_len = memory.len();
    let count = iovs_len as usize;
    let layout = memory
        .with_read_slot(iovs, count * P1_IOVEC_BYTES, |table| {
            let mut result = Preview1Iovs::new();
            let mut byte_len = 0_u32;
            let mut entry = [0_u8; P1_IOVEC_BYTES];
            for index in 0..count {
                table.read_at(index * P1_IOVEC_BYTES, &mut entry);
                let ptr = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
                let len = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
                p1_checked_guest_array(memory_len, GuestAddress::wasm32(ptr), len as usize, 1)?;
                // Iovecs may overlap, so the sum is not bounded by memory; it is
                // bounded by the `size` result type, as POSIX `readv`/`writev`
                // refuse a sum that overflows theirs.
                byte_len = byte_len.checked_add(len).ok_or(p1::errno::INVAL)?;
                result.push((ptr, len));
            }
            Ok::<_, i32>(Preview1IovLayout {
                iovs: result,
                byte_len,
            })
        })
        .await?;
    Ok(layout?)
}

/// The guest bytes `layout`'s iovecs name, copied out one bounded chunk at
/// a time ([`GUEST_IO_CHUNK_BYTES`]) so a gathered write holds kernel memory
/// for a chunk, never for the whole transfer.
///
/// Each span of a chunk is read through the accessor, so a span whose page
/// is swapped out waits for it, and nothing but the position of the next
/// byte is kept across that wait: a chunk that stops part-way leaves the
/// gather at the last span it finished.
pub(super) struct Preview1Gather {
    iovs: Preview1Iovs,
    /// The iovec the next byte comes from, and how far into it.
    range: usize,
    offset: usize,
    remaining: usize,
}

impl Preview1Gather {
    pub(super) fn new(
        memory: &Preview1AsyncMemory,
        layout: &Preview1IovLayout,
    ) -> Result<Self, i32> {
        for &(ptr, len) in &layout.iovs {
            p1_checked_guest_array(memory.len(), GuestAddress::wasm32(ptr), len as usize, 1)?;
        }
        Ok(Self {
            iovs: layout.iovs.clone(),
            range: 0,
            offset: 0,
            remaining: layout.byte_len as usize,
        })
    }

    /// The bytes not yet taken.
    pub(super) fn remaining(&self) -> usize {
        self.remaining
    }

    /// The length of the next chunk.
    pub(super) fn next_len(&self) -> usize {
        self.remaining.min(GUEST_IO_CHUNK_BYTES)
    }

    /// Copies the next `destination.len()` bytes, which is at most
    /// [`Self::remaining`], into `destination`.
    pub(super) async fn fill(
        &mut self,
        memory: &Preview1AsyncMemory,
        destination: &mut [u8],
    ) -> Result<(), GuestAccessError> {
        debug_assert!(
            destination.len() <= self.remaining,
            "a gathered chunk is no longer than what is left"
        );
        let mut rest = destination;
        while !rest.is_empty() {
            let (ptr, len) = self.iovs[self.range];
            let available = len as usize - self.offset;
            if available == 0 {
                self.range += 1;
                self.offset = 0;
                continue;
            }
            let take = available.min(rest.len());
            let (head, tail) = rest.split_at_mut(take);
            let source = GuestAddress::wasm32(ptr).offset(self.offset as u64);
            memory.read_into(source, head).await?;
            rest = tail;
            self.offset += take;
            self.remaining -= take;
        }
        Ok(())
    }

    /// The next chunk, or `None` once every byte was taken.
    pub(super) async fn next_chunk(
        &mut self,
        memory: &Preview1AsyncMemory,
    ) -> Result<Option<Vec<u8>>, GuestAccessError> {
        if self.remaining == 0 {
            return Ok(None);
        }
        let mut chunk = vec![0; self.next_len()];
        self.fill(memory, &mut chunk).await?;
        Ok(Some(chunk))
    }

    /// Lands everything `write` staged straight from the guest's buffers
    /// into the filesystem's own destinations, so each byte is copied
    /// once, and answers where the write began and how many bytes landed.
    ///
    /// Before each round is submitted, every page its bytes come from is
    /// brought in, and the final check that finds them all present runs
    /// in the poll that fills them: `fill` returns synchronously, so
    /// nothing awaits between the two.
    pub(super) async fn submit_staged<Write: PreparedWrite>(
        &mut self,
        memory: &Preview1AsyncMemory,
        mut write: Write,
    ) -> Result<FsResult<Landed>, GuestAccessError> {
        loop {
            self.bring_in(memory, write.staged_len()).await?;
            let submitted = write.fill(|_, destination| self.fill_present(memory, destination));
            match submitted.submit().await {
                Ok(WriteProgress::More(next)) => write = next,
                Ok(WriteProgress::Done(landed)) => return Ok(Ok(landed)),
                Err(error) => return Ok(Err(error)),
            }
        }
    }

    /// Returns in a poll that has found every page of the next `len`
    /// gathered bytes present, faulting in each one that is out first.
    pub(super) async fn bring_in(
        &self,
        memory: &Preview1AsyncMemory,
        len: usize,
    ) -> Result<(), GuestAccessError> {
        let Some(residency) = &memory.residency else {
            return Ok(());
        };
        'check: loop {
            let mut range = self.range;
            let mut offset = self.offset;
            let mut left = len;
            while left > 0 {
                let (ptr, span) = self.iovs[range];
                let available = span as usize - offset;
                if available == 0 {
                    range += 1;
                    offset = 0;
                    continue;
                }
                let take = available.min(left);
                let at = memory
                    .memory
                    .base
                    .checked_add(ptr as usize)
                    .and_then(|v| v.checked_add(offset))
                    .ok_or(GuestAccessError::OutOfBounds)?;
                if let Some(fault) =
                    residency.fault_in_first_swapped(VirtRange::new(VirtAddr::new(at), take))
                {
                    fault.await?;
                    continue 'check;
                }
                offset += take;
                left -= take;
            }
            return Ok(());
        }
    }

    /// Copies the next `destination.len()` bytes, which is at most
    /// [`Self::remaining`], into `destination`, from pages the caller saw
    /// present in this poll ([`Self::bring_in`]).
    pub(super) fn fill_present(&mut self, memory: &Preview1AsyncMemory, destination: &mut [u8]) {
        debug_assert!(
            destination.len() <= self.remaining,
            "a gathered round is no longer than what is left"
        );
        let mut rest = destination;
        while !rest.is_empty() {
            let (ptr, len) = self.iovs[self.range];
            let available = len as usize - self.offset;
            if available == 0 {
                self.range += 1;
                self.offset = 0;
                continue;
            }
            let take = available.min(rest.len());
            let src_addr = memory
                .memory
                .base
                .checked_add(ptr as usize)
                .and_then(|v| v.checked_add(self.offset))
                .expect("validated gather iovec address overflowed");
            let (head, tail) = rest.split_at_mut(take);
            // SAFETY: `Self::new` checked every iovec against the guest's
            // linear memory, which never moves or shrinks while the
            // instance lives, `bring_in` found these pages present in
            // this poll, and `copy_from_guest` uses atomic loads when backed
            // by `SharedMemory`.
            unsafe {
                copy_from_guest(src_addr as *const u8, head, memory.memory.shared);
            }
            rest = tail;
            self.offset += take;
            self.remaining -= take;
        }
    }

    /// Everything still held, in one piece, for a datagram that can carry
    /// at most `max` bytes. A datagram goes out whole, so a payload the
    /// protocol cannot carry is `EMSGSIZE` before any kernel memory is
    /// held for it.
    pub(super) async fn datagram(
        &mut self,
        memory: &Preview1AsyncMemory,
        max: usize,
    ) -> Result<Vec<u8>, P1Stop> {
        if self.remaining > max {
            return Err(P1Stop::Errno(p1::errno::MSGSIZE));
        }
        let mut payload = vec![0; self.remaining];
        self.fill(memory, &mut payload).await?;
        Ok(payload)
    }
}

/// A stream a gathered send goes out on, one chunk at a time.
pub(super) trait Preview1ChunkedStream {
    /// Takes the next `len` bytes out of `gather` and sends them, answering
    /// how many bytes the stream accepted (`<= len`).
    fn send(
        &mut self,
        memory: &Preview1AsyncMemory,
        gather: &mut Preview1Gather,
        len: usize,
    ) -> impl Future<Output = Result<Result<usize, i32>, GuestAccessError>> + Send;
}

/// Sends everything `gather` still holds on `stream`, one chunk at a
/// time, and reports how many bytes went. An empty transfer reaches `stream`
/// once. A partial chunk or a refusal after some bytes went leaves those bytes
/// sent: the guest meets the refusal on its next call.
pub(super) async fn p1_send_gathered(
    memory: &Preview1AsyncMemory,
    gather: &mut Preview1Gather,
    stream: &mut impl Preview1ChunkedStream,
) -> Result<u32, P1Stop> {
    let mut sent = 0_u32;
    loop {
        let len = gather.next_len();
        match stream.send(memory, gather, len).await? {
            Ok(written) => {
                debug_assert!(written <= len, "stream accepted more bytes than offered");
                // The iovecs' sum fits a `u32`, so no count of it overflows.
                sent += written as u32;
                if written < len {
                    break;
                }
            }
            Err(_) if sent > 0 => break,
            Err(errno) => return Err(P1Stop::Errno(errno)),
        }
        if gather.remaining() == 0 {
            break;
        }
    }
    Ok(sent)
}

/// A file a gathered write lands in, one chunk at a time.
pub(super) trait Preview1ChunkedFile {
    /// Why the file refused a chunk.
    type Refusal;

    /// Takes the next `len` bytes out of `gather`, lands them at
    /// `position`, and answers the end of the file they reached and how
    /// many of them landed: fewer than `len` when the file ran out of
    /// space after storing a prefix. A page of the guest's buffers that
    /// cannot come back from swap ends the write.
    fn land(
        &mut self,
        memory: &Preview1AsyncMemory,
        gather: &mut Preview1Gather,
        position: WritePosition,
        len: usize,
    ) -> impl Future<Output = Result<Result<ChunkLanded, Self::Refusal>, GuestAccessError>> + Send;
}

/// What one chunk of a gathered write left in the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ChunkLanded {
    /// The end of the file the stored bytes reached.
    pub(super) end: u64,
    /// The bytes stored, at most the chunk's length.
    pub(super) len: usize,
}

/// What a gathered write to a file came to: the end of the file its last
/// chunk reached and how many bytes landed, or why the file refused the
/// first chunk.
pub(super) type Preview1Landed<Refusal> = Result<(u64, u32), Refusal>;

/// Lands everything `gather` still holds in `file`, one chunk at a time
/// from `position`, and reports the end of the file the last chunk reached
/// and how many bytes landed. An empty transfer reaches the file once, as
/// it reports the end of the file an append reached.
///
/// Every chunk of an append goes to the end the file has when it arrives,
/// so it never lands on what another writer appended in between; a
/// positioned write continues where its last chunk ended. A refusal after
/// some chunks landed is a short write: the guest meets the refusal on its
/// next call. A chunk the file stored only a prefix of ends the write there.
pub(super) async fn p1_write_gathered<File: Preview1ChunkedFile + Send>(
    memory: &Preview1AsyncMemory,
    gather: &mut Preview1Gather,
    position: WritePosition,
    file: &mut File,
) -> Result<Preview1Landed<File::Refusal>, GuestAccessError> {
    let len = gather.next_len();
    let first = match file.land(memory, gather, position, len).await? {
        Ok(landed) => landed,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let mut end = first.end;
    // The iovecs' sum fits a `u32`, so no count of it overflows.
    let mut written = first.len as u32;
    let mut short = first.len < len;
    while gather.remaining() > 0 && !short {
        let next = match position {
            WritePosition::End => WritePosition::End,
            WritePosition::At(_) => WritePosition::At(end),
        };
        let len = gather.next_len();
        let Ok(chunk) = file.land(memory, gather, next, len).await? else {
            break;
        };
        end = chunk.end;
        written += chunk.len as u32;
        short = chunk.len < len;
    }
    Ok(Ok((end, written)))
}

pub(super) fn p1_read_memory<T>(
    _caller: &mut Caller<'_, T>,
    memory: Preview1Memory,
    ptr: GuestAddress,
    len: usize,
) -> Result<Vec<u8>, ProgramExecError> {
    preview1_read_memory(memory, ptr, len)
}

pub(super) fn p1_read_memory_into<T>(
    _caller: &mut Caller<'_, T>,
    memory: Preview1Memory,
    ptr: GuestAddress,
    bytes: &mut [u8],
) -> Result<(), ProgramExecError> {
    preview1_read_memory_into(memory, ptr, bytes)
}

pub(super) fn p1_write_memory<T>(
    _caller: &mut Caller<'_, T>,
    memory: Preview1Memory,
    ptr: GuestAddress,
    bytes: &[u8],
) -> i32 {
    preview1_write_memory(memory, ptr, bytes)
}

pub(super) fn p1_try_read_u32<T>(
    caller: &mut Caller<'_, T>,
    memory: Preview1Memory,
    ptr: GuestAddress,
) -> Result<u32, ProgramExecError> {
    let mut bytes = [0_u8; 4];
    p1_read_memory_into(caller, memory, ptr, &mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

pub(super) fn p1_try_read_u8<T>(
    caller: &mut Caller<'_, T>,
    memory: Preview1Memory,
    ptr: GuestAddress,
) -> Result<u8, ProgramExecError> {
    let mut bytes = [0_u8; 1];
    p1_read_memory_into(caller, memory, ptr, &mut bytes)?;
    Ok(bytes[0])
}

pub(super) fn p1_try_read_u64<T>(
    caller: &mut Caller<'_, T>,
    memory: Preview1Memory,
    ptr: GuestAddress,
) -> Result<u64, ProgramExecError> {
    let mut bytes = [0_u8; 8];
    p1_read_memory_into(caller, memory, ptr, &mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

pub(super) fn p1_write_u8<T>(
    caller: &mut Caller<'_, T>,
    memory: Preview1Memory,
    ptr: GuestAddress,
    value: u8,
) -> i32 {
    p1_write_memory(caller, memory, ptr, &[value])
}

pub(super) fn p1_write_u16<T>(
    caller: &mut Caller<'_, T>,
    memory: Preview1Memory,
    ptr: GuestAddress,
    value: u16,
) -> i32 {
    p1_write_memory(caller, memory, ptr, &value.to_le_bytes())
}

pub(super) fn p1_write_u32<T>(
    caller: &mut Caller<'_, T>,
    memory: Preview1Memory,
    ptr: GuestAddress,
    value: u32,
) -> i32 {
    p1_write_memory(caller, memory, ptr, &value.to_le_bytes())
}

pub(super) fn p1_write_u64<T>(
    caller: &mut Caller<'_, T>,
    memory: Preview1Memory,
    ptr: GuestAddress,
    value: u64,
) -> i32 {
    p1_write_memory(caller, memory, ptr, &value.to_le_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A guest memory of `len` bytes, backed by `backing`, on a machine
    /// that cannot swap. What the accessor does once pages go missing is
    /// `GuestResidency::with_present`'s, tested with the swap service.
    fn memory_over(backing: &mut [u8]) -> Preview1AsyncMemory {
        Preview1AsyncMemory {
            memory: Preview1Memory::exclusive_mut(backing),
            residency: None,
        }
    }

    fn run<F: Future>(future: F) -> F::Output {
        futures_lite::future::block_on(future)
    }

    #[test]
    fn a_write_lands_on_exactly_the_bytes_it_names() {
        let mut backing = vec![0_u8; 64];
        let memory = memory_over(&mut backing);
        run(
            memory.with_write_slot(GuestAddress::wasm32(8), 4, |mut slot| {
                slot.write_all(&0xdead_beef_u32.to_le_bytes())
            }),
        )
        .expect("in bounds");
        let mut expected = vec![0_u8; 64];
        expected[8..12].copy_from_slice(&0xdead_beef_u32.to_le_bytes());
        assert_eq!(backing, expected);
    }

    #[test]
    fn a_read_sees_the_bytes_it_names() {
        let mut backing: Vec<u8> = (0..64).collect();
        let memory = memory_over(&mut backing);
        let seen = run(memory.read_bytes(GuestAddress::wasm32(60), 4)).expect("in bounds");
        assert_eq!(seen, [60, 61, 62, 63]);
    }

    /// A range that runs past the end of linear memory is the guest's
    /// mistake, and the closure never sees any of it.
    #[test]
    fn a_range_past_the_end_is_refused_before_anything_is_touched() {
        let mut backing = vec![0_u8; 64];
        let memory = memory_over(&mut backing);
        let mut ran = false;
        assert_eq!(
            run(memory.with_write_slot(GuestAddress::wasm32(61), 4, |_| ran = true)),
            Err(GuestAccessError::OutOfBounds)
        );
        assert_eq!(
            run(memory.with_read_slot(GuestAddress::wasm32(u32::MAX), 2, |_| ())),
            Err(GuestAccessError::OutOfBounds)
        );
        assert!(!ran, "an out-of-bounds access never reaches its closure");
        assert_eq!(backing, vec![0_u8; 64]);
    }

    /// Every width reads little-endian, as the guest stores it, and a
    /// write of the same width reads back as what was written.
    #[test]
    fn integers_round_trip_little_endian_at_every_width() {
        let mut backing = vec![0_u8; 64];
        let memory = memory_over(&mut backing);
        run(async {
            memory.write_u8(GuestAddress::wasm32(1), 0xa5).await?;
            memory.write_u16(GuestAddress::wasm32(2), 0x1234).await?;
            memory
                .write_u32(GuestAddress::wasm32(8), 0xdead_beef)
                .await?;
            memory
                .write_u64(GuestAddress::wasm32(16), 0x0102_0304_0506_0708)
                .await?;
            assert_eq!(memory.read_u8(GuestAddress::wasm32(1)).await?, 0xa5);
            assert_eq!(memory.read_u16(GuestAddress::wasm32(2)).await?, 0x1234);
            assert_eq!(memory.read_u32(GuestAddress::wasm32(8)).await?, 0xdead_beef);
            assert_eq!(
                memory.read_u64(GuestAddress::wasm32(16)).await?,
                0x0102_0304_0506_0708
            );
            assert_eq!(
                memory.read_array::<2>(GuestAddress::wasm32(2)).await?,
                [0x34, 0x12]
            );
            Ok::<_, GuestAccessError>(())
        })
        .expect("in bounds");
        assert_eq!(backing[2..4], [0x34, 0x12]);
        assert_eq!(backing[8..12], [0xef, 0xbe, 0xad, 0xde]);
    }

    /// A fixed-width access that runs past the end is refused whole.
    #[test]
    fn a_wide_access_straddling_the_end_is_refused() {
        let mut backing = vec![0_u8; 8];
        let memory = memory_over(&mut backing);
        assert_eq!(
            run(memory.write_u64(GuestAddress::wasm32(4), u64::MAX)),
            Err(GuestAccessError::OutOfBounds)
        );
        assert_eq!(
            run(memory.read_u32(GuestAddress::wasm32(6))),
            Err(GuestAccessError::OutOfBounds)
        );
        assert_eq!(backing, vec![0_u8; 8], "nothing of a refused write landed");
    }

    /// A path is read as UTF-8 whatever script it is in, and bytes that
    /// are not UTF-8 are `EFAULT`, as is a range outside memory.
    #[test]
    fn a_path_reads_as_utf8_in_chinese_japanese_and_korean() {
        for path in ["/数据/文件.txt", "/データ/ファイル.txt", "/데이터/파일.txt"] {
            let mut backing = vec![0_u8; 128];
            backing[10..10 + path.len()].copy_from_slice(path.as_bytes());
            let memory = memory_over(&mut backing);
            assert_eq!(
                run(memory.read_path(GuestAddress::wasm32(10), path.len() as u32)),
                Ok(path.to_owned())
            );
        }
        let mut backing = vec![0xff_u8; 16];
        let memory = memory_over(&mut backing);
        assert_eq!(
            run(memory.read_path(GuestAddress::wasm32(0), 4)),
            Err(P1Stop::Errno(p1::errno::FAULT))
        );
        assert_eq!(
            run(memory.read_path(GuestAddress::wasm32(8), 16)),
            Err(P1Stop::Errno(p1::errno::FAULT))
        );
    }

    /// Bytes scatter over the buffers in order, each as far as they reach,
    /// and the count that went is written last.
    #[test]
    fn bytes_scatter_over_the_buffers_in_order() {
        let mut backing = vec![0_u8; 64];
        let memory = memory_over(&mut backing);
        let payload = "你好こんにちは안녕".as_bytes();
        run(memory.write_iovs_from_bytes(
            &[(0, 4), (10, 5), (20, 100)],
            payload,
            GuestAddress::wasm32(60),
        ))
        .expect("every buffer is in bounds");
        assert_eq!(backing[0..4], payload[0..4]);
        assert_eq!(backing[10..15], payload[4..9]);
        assert_eq!(backing[20..20 + payload.len() - 9], payload[9..]);
        assert_eq!(
            backing[60..64],
            (payload.len() as u32).to_le_bytes(),
            "the count of bytes that went"
        );
    }

    /// A buffer out of bounds stops the scatter with `EFAULT` and leaves
    /// the buffers before it written.
    #[test]
    fn a_scatter_stops_at_a_buffer_out_of_bounds() {
        let mut backing = vec![0_u8; 32];
        let memory = memory_over(&mut backing);
        assert_eq!(
            run(memory.write_iovs_from_bytes(
                &[(0, 4), (30, 8)],
                &[7; 12],
                GuestAddress::wasm32(16)
            )),
            Err(P1Stop::Errno(p1::errno::FAULT))
        );
        assert_eq!(backing[0..4], [7; 4]);
        assert_eq!(backing[16..20], [0; 4], "no count was reported");
    }

    #[test]
    fn an_empty_range_at_the_end_is_in_bounds() {
        let mut backing = vec![0_u8; 64];
        let memory = memory_over(&mut backing);
        assert_eq!(
            run(memory.read_bytes(GuestAddress::wasm32(64), 0)).map(|bytes| bytes.len()),
            Ok(0)
        );
    }

    /// A staged write of one round that records what its fill copied, the
    /// way a filesystem's destination takes a round's bytes.
    struct RecordingWrite {
        len: usize,
        landed: std::sync::Arc<std::sync::Mutex<Option<Vec<u8>>>>,
    }

    impl PreparedWrite for RecordingWrite {
        type Filled = FsResult<WriteProgress<Self>>;

        fn staged_len(&self) -> usize {
            self.len
        }

        fn fill<F>(self, mut fill: F) -> Self::Filled
        where
            F: FnMut(usize, &mut [u8]),
        {
            let mut destination = vec![0_u8; self.len];
            fill(0, &mut destination);
            *self.landed.lock().expect("the record is not poisoned") = Some(destination);
            Ok(WriteProgress::Done(Landed {
                offset: 0,
                len: self.len,
            }))
        }
    }

    /// A file write whose source spans a present page and an evicted one.
    struct StagedWrite {
        swap: crate::memory::GuestSwap,
        /// The gather the write reads from.
        gather: Preview1Gather,
        write: RecordingWrite,
        /// What the write's fill landed, once it ran.
        landed: std::sync::Arc<std::sync::Mutex<Option<Vec<u8>>>>,
        /// The bytes the guest wrote.
        source: Vec<u8>,
    }

    fn staged_write_over_an_evicted_page() -> StagedWrite {
        let mut swap = crate::memory::GuestSwap::new(3);
        let source = cjk_bytes(600);
        let start = 2 * TEST_PAGE - 200;
        swap.bytes_mut()[start..start + source.len()].copy_from_slice(&source);
        swap.bytes_mut()[..8].copy_from_slice(
            &[
                (start as u32).to_le_bytes(),
                (source.len() as u32).to_le_bytes(),
            ]
            .concat(),
        );
        let memory = Preview1AsyncMemory::over_swap(&swap);
        let layout = run(p1_read_iovs_with_byte_len(
            &memory,
            GuestAddress::wasm32(0),
            1,
        ))
        .unwrap_or_else(|_| panic!("the iovec fits"));
        let gather = Preview1Gather::new(&memory, &layout).expect("the buffer fits");
        swap.evict(2);
        let landed = std::sync::Arc::default();
        let write = RecordingWrite {
            len: source.len(),
            landed: std::sync::Arc::clone(&landed),
        };
        StagedWrite {
            swap,
            gather,
            write,
            landed,
            source,
        }
    }

    /// A gathered file write over a page that is out stages nothing until
    /// the page is back, then copies its bytes once, straight into the
    /// filesystem's destination, intact.
    #[test]
    fn a_staged_write_waits_for_an_evicted_source_page_then_lands_it_whole() {
        let StagedWrite {
            mut swap,
            mut gather,
            write,
            landed,
            source,
        } = staged_write_over_an_evicted_page();
        let memory = Preview1AsyncMemory::over_swap(&swap);
        let mut submit = core::pin::pin!(gather.submit_staged(&memory, write));
        assert!(
            poll_once(submit.as_mut()).is_none(),
            "the round waits for the page"
        );
        assert!(
            landed.lock().expect("unpoisoned").is_none(),
            "the fill did not run over a page that is out"
        );
        assert_eq!(swap.queued_faults(), 1, "the page was asked for");

        swap.serve();
        assert!(matches!(
            poll_once(submit.as_mut()),
            Some(Ok(Ok(Landed {
                offset: 0,
                len: 600
            })))
        ));
        assert!(
            landed.lock().expect("unpoisoned").as_deref() == Some(&source[..]),
            "the bytes landed as the guest wrote them"
        );
    }

    /// A source page that cannot come back ends the write with the swap
    /// failure, which traps the guest, and the fill never runs.
    #[test]
    fn a_staged_write_over_a_lost_page_traps_without_filling() {
        let StagedWrite {
            mut swap,
            mut gather,
            write,
            landed,
            ..
        } = staged_write_over_an_evicted_page();
        swap.fail_reads(1);
        let memory = Preview1AsyncMemory::over_swap(&swap);
        let mut submit = core::pin::pin!(gather.submit_staged(&memory, write));
        assert!(poll_once(submit.as_mut()).is_none());
        swap.serve();
        assert!(matches!(
            poll_once(submit.as_mut()),
            Some(Err(GuestAccessError::Swap(SwapFaultError::Backend)))
        ));
        assert!(landed.lock().expect("unpoisoned").is_none());
    }

    /// A guest memory of three pages whose middle page holds text and is
    /// out, the instance it belongs to, and the turns its driver takes.
    struct DriverMemory {
        swap: crate::memory::GuestSwap,
        registry: crate::InstanceRegistry,
        /// The store's activity, which has to outlive the turns.
        _activity: crate::InstanceActivity,
        cpu: crate::test_support::ManualClockCpu,
        turns: crate::component::GuestTurns<
            crate::test_support::ManualClockCpu,
            crate::test_support::TestRuntimeState,
            (),
        >,
        /// The text on the evicted page.
        text: Vec<u8>,
    }

    fn driver_over_an_evicted_page() -> DriverMemory {
        let mut swap = crate::memory::GuestSwap::new(3);
        let text = cjk_bytes(300);
        let start = TEST_PAGE - 100;
        swap.bytes_mut()[start..start + text.len()].copy_from_slice(&text);
        swap.evict(1);
        let registry = crate::InstanceRegistry::new();
        let instance = registry.register("asyncify-driver", 0);
        let activity = crate::InstanceActivity::new(instance, 0);
        let cpu = crate::test_support::ManualClockCpu::new();
        let turns = crate::component::GuestTurns::new(
            activity.turns(),
            cpu.clone(),
            crate::test_support::TestRuntimeState::default(),
            (),
        );
        DriverMemory {
            swap,
            registry,
            _activity: activity,
            cpu,
            turns,
            text,
        }
    }

    /// A read the driver makes between the guest's calls waits for an
    /// evicted page off the processor, then copies while its instance is
    /// on one, which is what keeps the page in from the check to the copy.
    #[test]
    fn a_driver_read_over_an_evicted_page_copies_inside_a_turn() {
        let DriverMemory {
            mut swap,
            registry,
            _activity,
            cpu,
            turns,
            text,
        } = driver_over_an_evicted_page();
        let memory = Preview1AsyncMemory::over_swap(&swap);
        let read = memory.with_read_slot(
            GuestAddress::wasm32((TEST_PAGE - 100) as u32),
            text.len(),
            |slot| {
                let mut bytes = vec![0_u8; text.len()];
                slot.read_at(0, &mut bytes);
                let idle = registry.idle_instances(cpu.now().ticks(), 0);
                (bytes, idle)
            },
        );
        let mut driven = core::pin::pin!(in_guest_turn(turns, read));
        assert!(poll_once(driven.as_mut()).is_none());
        assert_eq!(swap.queued_faults(), 1);
        assert_eq!(
            registry.idle_instances(cpu.now().ticks(), 0).len(),
            1,
            "the instance waits for its page off the processor"
        );
        swap.serve();
        let (bytes, idle) = poll_once(driven.as_mut())
            .expect("the page is back")
            .expect("the read lands");
        assert_eq!(bytes, text);
        assert!(idle.is_empty(), "the copy ran during the instance's turn");
    }

    /// A page the driver needs that cannot come back is the guest's trap,
    /// reported the way a host call's trap over a lost page is.
    #[test]
    fn a_driver_read_over_a_lost_page_fails_the_program() {
        let DriverMemory {
            mut swap,
            _activity,
            turns,
            text,
            ..
        } = driver_over_an_evicted_page();
        swap.fail_reads(1);
        let memory = Preview1AsyncMemory::over_swap(&swap);
        let read = memory.read_bytes(GuestAddress::wasm32((TEST_PAGE - 100) as u32), text.len());
        let mut driven = core::pin::pin!(in_guest_turn(turns, read));
        assert!(poll_once(driven.as_mut()).is_none());
        swap.serve();
        let error = poll_once(driven.as_mut())
            .expect("the fault is answered")
            .expect_err("the page is lost");
        assert_eq!(error.kind, ProgramExecErrorKind::Internal);
        assert!(matches!(
            error.detail,
            ProgramExecErrorDetail::RuntimeFailure(_)
        ));
    }

    #[test]
    fn shared_memory_accessors_preserve_padding_and_handle_aligned_and_unaligned_futex() {
        let cells: Vec<core::cell::UnsafeCell<u8>> =
            (0..64).map(|_| core::cell::UnsafeCell::new(0xcc)).collect();
        let memory = Preview1AsyncMemory {
            memory: Preview1Memory::from_test_shared(&cells),
            residency: None,
        };
        run(async {
            // `with_write_slot` writes only the specified sub-ranges, leaving padding untouched.
            memory
                .with_write_slot(GuestAddress::wasm32(4), 12, |mut slot| {
                    slot.write_at(0, &0x1122_3344_u32.to_le_bytes());
                    slot.write_at(8, &0x5566_7788_u32.to_le_bytes());
                })
                .await?;
            let mut armed_called = false;
            let (tag, aligned) = memory
                .load_u32_armed(GuestAddress::wasm32(4), || {
                    armed_called = true;
                    7u8
                })
                .await?;
            assert!(armed_called);
            assert_eq!(tag, 7);
            assert_eq!(aligned, 0x1122_3344);
            // Padding bytes 8..12 remain 0xcc.
            assert_eq!(
                memory.read_bytes(GuestAddress::wasm32(8), 4).await?,
                [0xcc; 4]
            );
            // Unaligned futex load falls back to fenced atomic byte reads.
            memory
                .write_bytes(GuestAddress::wasm32(17), &0xdead_beef_u32.to_le_bytes())
                .await?;
            let (_, unaligned) = memory
                .load_u32_armed(GuestAddress::wasm32(17), || ())
                .await?;
            assert_eq!(unaligned, 0xdead_beef);
            // Staged slice producer commits only the produced prefix.
            let produced = memory
                .write_into_slice_or_staged(GuestAddress::wasm32(24), 16, |buf| {
                    buf[..5].copy_from_slice(b"hello");
                    (5, 5usize)
                })
                .await?;
            assert_eq!(produced, 5);
            assert_eq!(
                memory.read_bytes(GuestAddress::wasm32(24), 6).await?,
                [b'h', b'e', b'l', b'l', b'o', 0xcc]
            );
            Ok::<_, GuestAccessError>(())
        })
        .expect("shared memory operations succeed");
    }

    #[test]
    fn shared_memory_concurrent_host_access_is_data_race_free() {
        use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
        use std::sync::Arc;

        #[repr(C, align(4))]
        struct SyncSharedBuf([core::cell::UnsafeCell<u8>; 128]);
        // SAFETY: all concurrent accesses in this test use same-size atomic operations.
        unsafe impl Sync for SyncSharedBuf {}

        let cells = Arc::new(SyncSharedBuf(core::array::from_fn(|_| {
            core::cell::UnsafeCell::new(0)
        })));
        let stop = Arc::new(AtomicBool::new(false));
        let writer_cells = Arc::clone(&cells);
        let writer_stop = Arc::clone(&stop);
        let writer = std::thread::spawn(move || {
            let mut v = 0u32;
            while !writer_stop.load(Ordering::Relaxed) {
                v = v.wrapping_add(1);
                // Futex word at offset 0: 4-byte atomic store (matching Wasm `i32.atomic.store`).
                let futex_ptr = writer_cells.0[0].get().cast::<u32>();
                // SAFETY: `SyncSharedBuf` is 4-byte aligned and live for the thread's lifetime.
                let futex = unsafe { AtomicU32::from_ptr(futex_ptr) };
                futex.store(v.to_le(), Ordering::SeqCst);
                // Byte payload region at offset 8..40: 1-byte atomic stores.
                for cell in &writer_cells.0[8..40] {
                    // SAFETY: `cell.get()` is live for the thread's lifetime; atomic store.
                    let atom = unsafe { AtomicU8::from_ptr(cell.get()) };
                    atom.store(v as u8, Ordering::Relaxed);
                }
            }
        });

        let memory = Preview1AsyncMemory {
            memory: Preview1Memory::from_test_shared(&cells.0),
            residency: None,
        };
        run(async {
            for i in 0..16u8 {
                let _ = memory.read_bytes(GuestAddress::wasm32(8), 32).await?;
                let _ = memory
                    .load_u32_armed(GuestAddress::wasm32(0), || ())
                    .await?;
                memory
                    .write_bytes(GuestAddress::wasm32(64), &[i; 16])
                    .await?;
                let _ = memory
                    .write_into_slice_or_staged(GuestAddress::wasm32(80), 8, |buf| {
                        buf[..4].copy_from_slice(&[i; 4]);
                        (4, 4usize)
                    })
                    .await?;
            }
            Ok::<_, GuestAccessError>(())
        })
        .expect("concurrent shared memory host accesses succeed");

        stop.store(true, Ordering::Relaxed);
        writer.join().expect("writer thread joined cleanly");
    }
}
