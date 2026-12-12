//! EROFS images on a mount-source disk, mounted read-only.
//!
//! [`ErofsFs`] adapts `erofs-rs`'s async reader to the filesystem
//! contract. The reader asks for bytes through [`DiskImage`], whose
//! positional read is [`CachedDisk::read_at`]: every structure the reader
//! parses arrives through the kernel's block cache, and the reader keeps
//! no cache of its own beyond the superblock it validated at mount.
//!
//! The image is untrusted device input. The reader validates every
//! structure it decodes and answers a malformed one with an error, which
//! fails the operation that reached it; [`ErofsFs::mount`] verifies the
//! superblock checksum, which the reader does not, before the filesystem
//! exists.
//!
//! # Concurrency contract
//!
//! An [`ErofsFs`] is an immutable, cloneable handle: the reader holds the
//! parsed superblock and nothing it writes after mount, so every
//! processor resolves paths and reads files through one at once, under
//! the block cache's own contract (a hit takes no lock, a miss one bucket
//! stripe).

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::convert::Infallible;

use bytes::{Bytes, BytesMut};
use crc::{CRC_32_ISCSI, Crc};
use erofs_rs::DirCursor;
use erofs_rs::r#async::EroFS;
use erofs_rs::backend::AsyncImage;
use erofs_rs::types::{DirentFileType, FeatureCompat, FileType, Inode, SUPER_BLOCK_OFFSET};
use helios_hal::fs::{
    BlockDevice, BlockSerial, DeviceId, DirCookie, DirEntry, DirStream, FileSystem, FsError,
    FsPath, FsResult, Metadata, NodeId, NodeKind, OpenFlags, RenameMode, WritePosition,
};
use thiserror::Error;
use triomphe::Arc;

use crate::{BlockCacheError, BlockPages, CachedDisk};

/// CRC-32C, the checksum EROFS stores in its superblock.
const CASTAGNOLI: Crc<u32> = Crc::<u32>::new(&CRC_32_ISCSI);

/// Where the checksum sits in the superblock: after the 32-bit magic
/// (`struct erofs_super_block` in Linux's `fs/erofs/erofs_fs.h`).
const CHECKSUM_FIELD: core::ops::Range<usize> = 4..8;

/// Bytes the checksum loop reads from the cache at a time: one stack
/// buffer, so verifying an image allocates nothing.
const CHECKSUM_CHUNK: usize = 512;

/// Why an EROFS image could not be mounted.
#[derive(Debug, Error)]
pub enum ErofsError {
    #[error("reading the image failed: {0}")]
    Device(#[from] BlockCacheError),
    #[error(
        "the superblock checksum is {stored:#010x} but the superblock's bytes give {computed:#010x}"
    )]
    Checksum { stored: u32, computed: u32 },
    /// Everything the reader refused other than a failed disk read, which
    /// arrives as [`ErofsError::Device`] instead.
    #[error("the image is not a valid EROFS image: {0}")]
    Format(ReaderError),
}

/// What the reader answers over a mount-source disk: its own account of
/// the image, or the block cache's error for a read that failed
/// ([`erofs_rs::Error::Image`]).
pub type ReaderError = erofs_rs::Error<BlockCacheError>;

/// A mount-source disk as the reader sees it: bytes at offsets.
pub struct DiskImage<Device> {
    disk: CachedDisk<Device>,
}

impl<Device> AsyncImage for DiskImage<Device>
where
    Device: BlockDevice<Buffer = BlockPages>,
{
    type Error = BlockCacheError;

    async fn read_exact_at(
        &self,
        buf: &mut [u8],
        offset: u64,
    ) -> erofs_rs::Result<(), BlockCacheError> {
        if buf.is_empty() {
            return Ok(());
        }
        self.disk
            .read_at(offset, buf)
            .await
            .map_err(erofs_rs::Error::Image)
    }
}

/// An EROFS image, mounted read-only. Clones share it.
pub struct ErofsFs<Device: BlockDevice<Buffer = BlockPages>> {
    inner: Arc<ErofsInner<Device>>,
}

impl<Device: BlockDevice<Buffer = BlockPages>> Clone for ErofsFs<Device> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

struct ErofsInner<Device: BlockDevice<Buffer = BlockPages>> {
    reader: EroFS<DiskImage<Device>>,
    device: DeviceId,
    serial: BlockSerial,
    watch: super::FsWatchHub,
}

impl<Device> ErofsFs<Device>
where
    Device: BlockDevice<Buffer = BlockPages>,
{
    /// Reads and validates the image on `disk`, verifies its superblock
    /// checksum when the image carries one, and mounts it as `device`.
    pub async fn mount(disk: CachedDisk<Device>, device: DeviceId) -> Result<Self, ErofsError> {
        let serial = disk.serial();
        let reader =
            EroFS::new(DiskImage { disk: disk.clone() })
                .await
                .map_err(|error| match error {
                    erofs_rs::Error::Image(error) => ErofsError::Device(error),
                    error => ErofsError::Format(error),
                })?;
        let super_block = reader.super_block();
        if super_block
            .feature_compat_flags()
            .contains(FeatureCompat::SB_CSUM)
        {
            verify_checksum(&disk, super_block.checksum, super_block.blk_size_bits).await?;
        }
        Ok(Self {
            inner: Arc::new(ErofsInner {
                reader,
                device,
                serial,
                watch: super::FsWatchHub::new(),
            }),
        })
    }

    /// Filesystem watch hub for this EROFS image.
    pub fn watch_hub(&self) -> &super::FsWatchHub {
        &self.inner.watch
    }

    fn reader(&self) -> &EroFS<DiskImage<Device>> {
        &self.inner.reader
    }

    /// The inode at `path`, without following a final symbolic link.
    async fn inode(&self, path: FsPath<'_>) -> FsResult<Inode> {
        let mut nid = self.reader().super_block().root_inode_id();
        if !path.is_root() {
            for segment in path.as_str().split('/') {
                nid = self
                    .reader()
                    .get_child_nid(nid, segment.as_bytes())
                    .await
                    .map_err(|error| self.fs_error(error))?
                    .ok_or(FsError::NoEntry)?;
            }
        }
        self.reader()
            .get_inode(nid)
            .await
            .map_err(|error| self.fs_error(error))
    }

    fn metadata(&self, inode: &Inode) -> FsResult<Metadata> {
        let kind = node_kind(inode.file_type())?;
        let (seconds, nanos) = inode.modified_unix();
        let modified_nanos = u64::try_from(seconds)
            .ok()
            .and_then(|seconds| seconds.checked_mul(1_000_000_000))
            .and_then(|nanos_of_seconds| nanos_of_seconds.checked_add(u64::from(nanos)))
            .ok_or(FsError::Overflow)?;
        Ok(Metadata {
            id: NodeId::new(self.inner.device, inode.id()),
            kind,
            link_count: u64::from(inode.nlink()),
            size: match kind {
                // A device inode's data field holds its device number.
                NodeKind::Directory
                | NodeKind::CharacterDevice
                | NodeKind::BlockDevice
                | NodeKind::Fifo
                | NodeKind::Socket => 0,
                NodeKind::File | NodeKind::Symlink => inode.data_size(),
            },
            access_nanos: modified_nanos,
            modified_nanos,
            status_nanos: modified_nanos,
        })
    }

    /// What an operation answers for a reader error: the structural
    /// answers the reader gives in so many words, and an I/O error for a
    /// disk read that failed and for everything that means the image is
    /// bad, each logged first with its own account.
    fn fs_error(&self, error: ReaderError) -> FsError {
        match error {
            erofs_rs::Error::PathNotFound(_) => FsError::NoEntry,
            erofs_rs::Error::NotADirectory(_) => FsError::NotDirectory,
            erofs_rs::Error::Image(error) => {
                // Every block cache error on a read means the disk did not
                // deliver the bytes: a device fault, a range the image
                // points past the disk's end, or a disk aborted under it.
                tracing::warn!(
                    %error,
                    serial = ?self.inner.serial,
                    "EROFS image read failed"
                );
                FsError::Io
            }
            error => {
                tracing::warn!(
                    %error,
                    serial = ?self.inner.serial,
                    "EROFS image is malformed or unreadable"
                );
                FsError::Io
            }
        }
    }
}

/// The kernel's kind for an inode's type. Device, FIFO and socket nodes
/// are reported as what they are and never opened (see [`NodeKind`]); a
/// type the image does not name is refused.
fn node_kind(file_type: FileType) -> FsResult<NodeKind> {
    match file_type {
        FileType::Directory => Ok(NodeKind::Directory),
        FileType::RegularFile => Ok(NodeKind::File),
        FileType::Symlink => Ok(NodeKind::Symlink),
        FileType::Fifo => Ok(NodeKind::Fifo),
        FileType::Socket => Ok(NodeKind::Socket),
        FileType::CharacterDevice => Ok(NodeKind::CharacterDevice),
        FileType::BlockDevice => Ok(NodeKind::BlockDevice),
        FileType::Unknown => Err(FsError::Unsupported),
    }
}

/// Verifies the superblock checksum: CRC-32C over the superblock's block
/// from the superblock on, with the checksum field read as zero, stored
/// without the final inversion (`erofs_superblock_csum_verify` in
/// Linux's `fs/erofs/super.c`).
async fn verify_checksum<Device>(
    disk: &CachedDisk<Device>,
    stored: u32,
    block_size_bits: u8,
) -> Result<(), ErofsError>
where
    Device: BlockDevice<Buffer = BlockPages>,
{
    // The reader accepted the superblock, so the block size is one it
    // supports; Linux covers a block's worth past the superblock's
    // offset, or the whole block when it is no larger than that offset.
    let block_bytes = 1_u64 << block_size_bits;
    let covered = if block_bytes > SUPER_BLOCK_OFFSET {
        block_bytes - SUPER_BLOCK_OFFSET
    } else {
        block_bytes
    };
    let mut digest = CASTAGNOLI.digest();
    let mut chunk = [0; CHECKSUM_CHUNK];
    let mut read = 0;
    while read < covered {
        let len = (covered - read).min(CHECKSUM_CHUNK as u64) as usize;
        let bytes = &mut chunk[..len];
        disk.read_at(SUPER_BLOCK_OFFSET + read, bytes).await?;
        if read == 0 {
            bytes[CHECKSUM_FIELD].fill(0);
        }
        digest.update(bytes);
        read += len as u64;
    }
    let computed = !digest.finalize();
    if computed != stored {
        return Err(ErofsError::Checksum { stored, computed });
    }
    Ok(())
}

trait ErofsPermissionBits {
    fn permission_bits(self) -> u32;
}

impl ErofsPermissionBits for u16 {
    fn permission_bits(self) -> u32 {
        u32::from(self) & 0o7777
    }
}

#[cfg(unix)]
impl ErofsPermissionBits for std::fs::Permissions {
    fn permission_bits(self) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        self.mode() & 0o7777
    }
}

impl<Device> ErofsFs<Device>
where
    Device: BlockDevice<Buffer = BlockPages> + 'static,
{
    /// The stored Unix ownership and mode bits of the inode at `path`.
    pub async fn unix_attributes(&self, path: FsPath<'_>) -> FsResult<super::UnixAttributes> {
        let inode = self.inode(path).await?;
        Ok(super::UnixAttributes {
            permissions: inode.permissions().permission_bits(),
            uid: inode.uid(),
            gid: inode.gid(),
        })
    }
}

/// An open directory stream over a read-only EROFS image.
pub struct ErofsDir<Device: BlockDevice<Buffer = BlockPages>> {
    fs: ErofsFs<Device>,
    inode: Inode,
}

impl<Device> DirStream for ErofsDir<Device>
where
    Device: BlockDevice<Buffer = BlockPages> + 'static,
{
    async fn read(&self, cookie: DirCookie, max_entries: usize) -> FsResult<Vec<DirEntry>> {
        let mut listing = self
            .fs
            .reader()
            .read_dir_inode(self.inode)
            .map_err(|error| self.fs.fs_error(error))?
            .resume_from(DirCursor::from_u64(cookie.raw()))
            .await
            .map_err(|error| match error {
                // A cookie this directory never handed out.
                erofs_rs::Error::OutOfRange(..) => FsError::Invalid,
                erofs_rs::Error::OutOfBounds(ref msg) if msg == "invalid directory cursor" => {
                    FsError::Invalid
                }
                error => self.fs.fs_error(error),
            })?;
        let mut entries = Vec::new();
        while entries.len() < max_entries {
            let Some(entry) = listing
                .next_entry()
                .await
                .map_err(|error| self.fs.fs_error(error))?
            else {
                break;
            };
            let name = String::from_utf8(entry.file_name().to_vec())
                .map_err(|_| FsError::IllegalByteSequence)?;
            let kind = match entry.file_type() {
                DirentFileType::Directory => NodeKind::Directory,
                DirentFileType::RegularFile => NodeKind::File,
                DirentFileType::Symlink => NodeKind::Symlink,
                DirentFileType::CharacterDevice => NodeKind::CharacterDevice,
                DirentFileType::BlockDevice => NodeKind::BlockDevice,
                DirentFileType::Fifo => NodeKind::Fifo,
                DirentFileType::Socket => NodeKind::Socket,
                // The entry carries no type of its own; the inode does.
                DirentFileType::Unknown => {
                    let inode = self
                        .fs
                        .reader()
                        .get_inode(entry.nid())
                        .await
                        .map_err(|error| self.fs.fs_error(error))?;
                    node_kind(inode.file_type())?
                }
            };
            let next = entry.cursor.to_u64().ok_or(FsError::Overflow)?;
            entries.push(DirEntry {
                name,
                kind,
                inode: entry.nid(),
                next: DirCookie::new(next),
            });
        }
        Ok(entries)
    }

    async fn rewind(&mut self) -> FsResult<()> {
        Ok(())
    }
}

impl<Device> FileSystem for ErofsFs<Device>
where
    Device: BlockDevice<Buffer = BlockPages> + 'static,
{
    type Payer = crate::StoragePayer;
    super::delegate_path_handles!();
    type Dir = ErofsDir<Device>;
    async fn stat(&self, path: FsPath<'_>) -> FsResult<Metadata> {
        let inode = self.inode(path).await?;
        self.metadata(&inode)
    }

    async fn open(
        &self,
        path: FsPath<'_>,
        flags: OpenFlags,
        _now: u64,
        _payer: &crate::StoragePayer,
    ) -> FsResult<helios_hal::fs::Opened<helios_hal::fs::OwnedFsPath>> {
        let metadata = match self.stat(path).await {
            Ok(metadata) => metadata,
            Err(FsError::NoEntry) if flags.contains(OpenFlags::CREATE) => {
                return Err(FsError::ReadOnly);
            }
            Err(error) => return Err(error),
        };
        if flags.contains(OpenFlags::CREATE | OpenFlags::EXCLUSIVE) {
            return Err(FsError::Exists);
        }
        if let Some(refusal) = metadata.kind.open_refusal() {
            return Err(refusal);
        }
        if flags.contains(OpenFlags::DIRECTORY) && metadata.kind != NodeKind::Directory {
            return Err(FsError::NotDirectory);
        }
        if flags.contains(OpenFlags::TRUNCATE) {
            return Err(FsError::ReadOnly);
        }
        Ok(helios_hal::fs::Opened {
            metadata,
            handle: helios_hal::fs::OwnedFsPath::from(path),
        })
    }

    async fn read_at(&self, path: FsPath<'_>, offset: u64, max_bytes: usize) -> FsResult<Bytes> {
        let inode = self.inode(path).await?;
        node_kind(inode.file_type())?.require_regular()?;
        let size = inode.data_size();
        if offset >= size {
            return Ok(Bytes::new());
        }
        // The file's own size bounds the buffer, whatever the caller asked.
        let len = usize::try_from(size - offset).map_or(max_bytes, |left| left.min(max_bytes));
        let file = self
            .reader()
            .open_inode_file(inode)
            .map_err(|error| self.fs_error(error))?;
        let mut buffer = BytesMut::zeroed(len);
        let mut filled = 0;
        while filled < len {
            let read = file
                .read_at(&mut buffer[filled..], offset + filled as u64)
                .await
                .map_err(|error| self.fs_error(error))?;
            if read == 0 {
                // The inode's size promised bytes its data does not hold.
                tracing::warn!(
                    serial = ?self.inner.serial,
                    inode = inode.id(),
                    offset = offset + filled as u64,
                    size,
                    "EROFS file ends before its recorded size"
                );
                return Err(FsError::Io);
            }
            filled += read;
        }
        Ok(buffer.freeze())
    }

    type Write = Infallible;

    async fn prepare_write(
        &self,
        _: FsPath<'_>,
        _: WritePosition,
        _: usize,
        _: u64,
        _: &crate::StoragePayer,
    ) -> FsResult<Infallible> {
        Err(FsError::ReadOnly)
    }

    async fn set_size(
        &self,
        _: FsPath<'_>,
        _: u64,
        _: u64,
        _: &crate::StoragePayer,
    ) -> FsResult<()> {
        Err(FsError::ReadOnly)
    }

    async fn set_times(
        &self,
        _: FsPath<'_>,
        _: Option<u64>,
        _: Option<u64>,
        _: u64,
        _: &crate::StoragePayer,
    ) -> FsResult<()> {
        Err(FsError::ReadOnly)
    }

    async fn open_dir(&self, path: FsPath<'_>) -> FsResult<ErofsDir<Device>> {
        let inode = self.inode(path).await?;
        if node_kind(inode.file_type())? != NodeKind::Directory {
            return Err(FsError::NotDirectory);
        }
        Ok(ErofsDir {
            fs: self.clone(),
            inode,
        })
    }

    async fn create_directory(
        &self,
        _: FsPath<'_>,
        _: u64,
        _: &crate::StoragePayer,
    ) -> FsResult<()> {
        Err(FsError::ReadOnly)
    }

    async fn remove_directory(
        &self,
        _: FsPath<'_>,
        _: u64,
        _: &crate::StoragePayer,
    ) -> FsResult<()> {
        Err(FsError::ReadOnly)
    }

    async fn unlink(&self, _: FsPath<'_>, _: u64, _: &crate::StoragePayer) -> FsResult<()> {
        Err(FsError::ReadOnly)
    }

    async fn rename(
        &self,
        _: FsPath<'_>,
        _: FsPath<'_>,
        _: RenameMode,
        _: u64,
        _: &crate::StoragePayer,
    ) -> FsResult<()> {
        Err(FsError::ReadOnly)
    }

    async fn link(
        &self,
        _: FsPath<'_>,
        _: FsPath<'_>,
        _: u64,
        _: &crate::StoragePayer,
    ) -> FsResult<()> {
        Err(FsError::ReadOnly)
    }

    async fn symlink(
        &self,
        _: &str,
        _: FsPath<'_>,
        _: u64,
        _: &crate::StoragePayer,
    ) -> FsResult<()> {
        Err(FsError::ReadOnly)
    }

    async fn read_link(&self, path: FsPath<'_>) -> FsResult<String> {
        let inode = self.inode(path).await?;
        if node_kind(inode.file_type())? != NodeKind::Symlink {
            return Err(FsError::Invalid);
        }
        let target = self
            .reader()
            .read_link_inode(inode)
            .await
            .map_err(|error| self.fs_error(error))?;
        String::from_utf8(target.into_vec()).map_err(|_| FsError::IllegalByteSequence)
    }

    async fn sync(&self, path: FsPath<'_>) -> FsResult<()> {
        // Nothing here is ever written, so everything is already durable.
        self.inode(path).await.map(drop)
    }

    async fn sync_data(&self, path: FsPath<'_>) -> FsResult<()> {
        self.inode(path).await.map(drop)
    }
}

#[cfg(test)]
mod tests;
