//! The filesystem node handle every guest ABI holds for an open object.
//!
//! A component's filesystem resource holds it directly; a POSIX descriptor,
//! whether a wasm program's or a native Linux process's, holds it through
//! the open file description in `helios-unix`. It is immutable once opened,
//! so clones are interchangeable; what POSIX shares between duplicated
//! descriptors (the offset, the status flags) lives in the open file
//! description, never here.

use alloc::string::String;

use bitflags::bitflags;

use crate::{CloseWatchGuard, ComponentFsNodeKind, MountHold, MountedOpenHandle, ObjectIdentity};

bitflags! {
    /// The rights a node handle was opened with, and the synchronisation it
    /// asked for. Each guest ABI maps its own open flags onto these.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct FsDescriptorFlags: u8 {
        const READ = 1 << 0;
        const WRITE = 1 << 1;
        const FILE_INTEGRITY_SYNC = 1 << 2;
        const DATA_INTEGRITY_SYNC = 1 << 3;
        const REQUESTED_WRITE_SYNC = 1 << 4;
        const MUTATE_DIRECTORY = 1 << 5;
    }
}

/// Optional Linux DRM / `dma-buf` / `sync_file` / `syncobj` object attached to
/// an open descriptor. Zero-sized when the `linux` feature is disabled.
#[derive(Clone, Default)]
pub(crate) struct DrmAttachment {
    #[cfg(feature = "linux")]
    inner: Option<crate::drm::DrmFd>,
}

impl DrmAttachment {
    pub(crate) const NONE: Self = Self {
        #[cfg(feature = "linux")]
        inner: None,
    };

    #[cfg(feature = "linux")]
    pub(crate) const fn some(fd: crate::drm::DrmFd) -> Self {
        Self { inner: Some(fd) }
    }

    #[cfg(feature = "linux")]
    pub(crate) fn as_ref(&self) -> Option<&crate::drm::DrmFd> {
        self.inner.as_ref()
    }
}

/// An open filesystem node: the guest path it names, what it named when it
/// was opened, and the rights it was opened with.
#[derive(Clone)]
pub struct FsDescriptor {
    pub(crate) path: String,
    pub(crate) kind: ComponentFsNodeKind,
    pub(crate) flags: FsDescriptorFlags,
    pub(crate) identity: Option<ObjectIdentity>,
    /// The hold on the mount `open-at` resolved this through, which keeps
    /// that mount from being unmounted while the node is open. `None` for a
    /// preopen or a working directory, which the process's authority names
    /// rather than an open, and for the namespace's root.
    #[expect(
        dead_code,
        reason = "held for its effect: a live share is what makes unmount busy"
    )]
    pub(crate) mount: Option<MountHold>,
    /// The underlying filesystem's open handle, retaining unlinked or unnamed
    /// inodes until the last descriptor and stream referencing them drop.
    pub(crate) open: Option<MountedOpenHandle>,
    /// Optional Linux DRM / synchronization object owned by this descriptor.
    #[cfg_attr(
        not(feature = "linux"),
        expect(dead_code, reason = "only read when the linux feature is enabled")
    )]
    pub(crate) drm: DrmAttachment,
    /// Optional RAII watch guard emitting `CLOSE_WRITE` / `CLOSE_NOWRITE` when
    /// the last clone of this open descriptor drops.
    #[cfg_attr(
        not(feature = "linux"),
        expect(
            dead_code,
            reason = "held for its drop effect when linux is disabled; also read for ACCESS events under linux"
        )
    )]
    pub(crate) close_watch: Option<CloseWatchGuard>,
}
