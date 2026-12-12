//! `helios:system/fs-watch` for the component host.
//!
//! Exposes the kernel's [`crate::FsWatcher`] primitive to WASI/Helios
//! components gated by [`crate::ProcessAuthority::derive_fs_watch_cap`]
//! (requiring directory `READ` authority covering the target path and confining
//! symlink resolution to the granting directory's floor).
//!
//! # Concurrency contract
//!
//! `add_watch` and `read` extract the caller's [`crate::ProcessAuthority`],
//! [`crate::Namespace`], and [`crate::FsWatcher`] handle inside `accessor.with`,
//! release the store, and run path resolution and event waits asynchronously
//! under the mount table and watch hub's own lock-free / non-nested contracts.

use alloc::string::String;
use alloc::vec::Vec;

use helios_hal::cpu::Cpu;
use helios_hal::fs::{FileSystem, FileSystemRights, FsError, NodeKind};
use wasmtime::component::{Accessor, HasSelf, Linker, Resource};

use super::StoreData;
use crate::wasmtime_adapter::bindings::fs_watch::bindings::helios::system::fs_watch as wit;
use crate::{
    ComponentHostNetwork, Follow, FsEvent, FsEventMask, FsWatcher, Namespace, ProcessAuthority,
    ProcessAuthorityError, WatchError, WatchId, WatchOptions,
};

/// Upper bound on events drained in a single WIT call so guest arguments cannot
/// trigger an unbounded kernel-heap allocation.
const MAX_WIT_EVENT_BATCH: usize = 4096;

pub(super) fn add_fs_watch_to_linker<CpuImpl, Net, StorageImpl, VsockImpl>(
    linker: &mut Linker<StoreData<CpuImpl, Net, StorageImpl, VsockImpl>>,
) -> wasmtime::Result<()>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    wit::add_to_linker::<_, HasSelf<StoreData<CpuImpl, Net, StorageImpl, VsockImpl>>>(
        linker,
        |state| state,
    )
}

fn mask_from_wit(mask: wit::EventMask) -> FsEventMask {
    let mut out = FsEventMask::empty();
    if mask.contains(wit::EventMask::ACCESS) {
        out |= FsEventMask::ACCESS;
    }
    if mask.contains(wit::EventMask::MODIFY) {
        out |= FsEventMask::MODIFY;
    }
    if mask.contains(wit::EventMask::ATTRIB) {
        out |= FsEventMask::ATTRIB;
    }
    if mask.contains(wit::EventMask::CLOSE_WRITE) {
        out |= FsEventMask::CLOSE_WRITE;
    }
    if mask.contains(wit::EventMask::CLOSE_NOWRITE) {
        out |= FsEventMask::CLOSE_NOWRITE;
    }
    if mask.contains(wit::EventMask::OPEN) {
        out |= FsEventMask::OPEN;
    }
    if mask.contains(wit::EventMask::MOVED_FROM) {
        out |= FsEventMask::MOVED_FROM;
    }
    if mask.contains(wit::EventMask::MOVED_TO) {
        out |= FsEventMask::MOVED_TO;
    }
    if mask.contains(wit::EventMask::CREATE) {
        out |= FsEventMask::CREATE;
    }
    if mask.contains(wit::EventMask::DELETE) {
        out |= FsEventMask::DELETE;
    }
    if mask.contains(wit::EventMask::DELETE_SELF) {
        out |= FsEventMask::DELETE_SELF;
    }
    if mask.contains(wit::EventMask::MOVE_SELF) {
        out |= FsEventMask::MOVE_SELF;
    }
    out
}

fn mask_to_wit(mask: FsEventMask) -> wit::EventMask {
    let mut out = wit::EventMask::empty();
    if mask.contains(FsEventMask::ACCESS) {
        out |= wit::EventMask::ACCESS;
    }
    if mask.contains(FsEventMask::MODIFY) {
        out |= wit::EventMask::MODIFY;
    }
    if mask.contains(FsEventMask::ATTRIB) {
        out |= wit::EventMask::ATTRIB;
    }
    if mask.contains(FsEventMask::CLOSE_WRITE) {
        out |= wit::EventMask::CLOSE_WRITE;
    }
    if mask.contains(FsEventMask::CLOSE_NOWRITE) {
        out |= wit::EventMask::CLOSE_NOWRITE;
    }
    if mask.contains(FsEventMask::OPEN) {
        out |= wit::EventMask::OPEN;
    }
    if mask.contains(FsEventMask::MOVED_FROM) {
        out |= wit::EventMask::MOVED_FROM;
    }
    if mask.contains(FsEventMask::MOVED_TO) {
        out |= wit::EventMask::MOVED_TO;
    }
    if mask.contains(FsEventMask::CREATE) {
        out |= wit::EventMask::CREATE;
    }
    if mask.contains(FsEventMask::DELETE) {
        out |= wit::EventMask::DELETE;
    }
    if mask.contains(FsEventMask::DELETE_SELF) {
        out |= wit::EventMask::DELETE_SELF;
    }
    if mask.contains(FsEventMask::MOVE_SELF) {
        out |= wit::EventMask::MOVE_SELF;
    }
    if mask.contains(FsEventMask::UNMOUNT) {
        out |= wit::EventMask::UNMOUNT;
    }
    if mask.contains(FsEventMask::Q_OVERFLOW) {
        out |= wit::EventMask::OVERFLOW;
    }
    if mask.contains(FsEventMask::IGNORED) {
        out |= wit::EventMask::IGNORED;
    }
    if mask.contains(FsEventMask::ISDIR) {
        out |= wit::EventMask::IS_DIR;
    }
    out
}

fn options_from_wit(options: wit::WatchOptions) -> WatchOptions {
    WatchOptions {
        only_dir: options.contains(wit::WatchOptions::ONLY_DIR),
        dont_follow: options.contains(wit::WatchOptions::DONT_FOLLOW),
        excl_unlink: options.contains(wit::WatchOptions::EXCL_UNLINK),
        mask_add: options.contains(wit::WatchOptions::MASK_ADD),
        mask_create: options.contains(wit::WatchOptions::MASK_CREATE),
        oneshot: options.contains(wit::WatchOptions::ONESHOT),
    }
}

fn event_to_wit(event: FsEvent) -> wit::FsEvent {
    wit::FsEvent {
        watch_id: event.watch.map(|id| id.get() as u32),
        mask: mask_to_wit(event.mask),
        cookie: event.cookie,
        name: event.name,
    }
}

fn map_watch_error(error: WatchError) -> wit::WatchError {
    match error {
        WatchError::InvalidMask => wit::WatchError::InvalidMask,
        WatchError::TooManyInstances | WatchError::TooManyWatches => wit::WatchError::LimitReached,
        WatchError::WatchExists => wit::WatchError::AlreadyExists,
        WatchError::InvalidWatch => wit::WatchError::InvalidWatch,
        WatchError::NotDirectory => wit::WatchError::NotDirectory,
        WatchError::PermissionDenied => wit::WatchError::PermissionDenied,
        WatchError::NotFound => wit::WatchError::NotFound,
        WatchError::Fs(fs) => map_fs_error(fs),
    }
}

fn map_fs_error(error: FsError) -> wit::WatchError {
    match error {
        FsError::Access | FsError::NotPermitted => wit::WatchError::PermissionDenied,
        FsError::NoEntry => wit::WatchError::NotFound,
        FsError::NotDirectory => wit::WatchError::NotDirectory,
        FsError::Invalid | FsError::NameTooLong | FsError::Loop => wit::WatchError::InvalidPath,
        _ => wit::WatchError::Io,
    }
}

fn map_authority_error(error: ProcessAuthorityError) -> wit::WatchError {
    match error {
        ProcessAuthorityError::DirectoryGrantExceedsAuthority(_) => {
            wit::WatchError::PermissionDenied
        }
        _ => wit::WatchError::InvalidPath,
    }
}

/// Resolves `path` under `authority` and `namespace`, enforces directory
/// `READ` authority and symlink floor confinement, and attaches the watch to
/// `watcher`.
pub(crate) async fn add_watch_checked<S: crate::Storage>(
    authority: &ProcessAuthority,
    namespace: &Namespace<S>,
    watcher: &FsWatcher,
    path: &str,
    mask: FsEventMask,
    options: WatchOptions,
) -> Result<WatchId, wit::WatchError> {
    let cap = authority
        .derive_fs_watch_cap(path)
        .map_err(map_authority_error)?;
    let follow = if options.dont_follow {
        Follow::No
    } else {
        Follow::Within(cap.floor())
    };
    let resolved = namespace
        .resolve_following(cap.path(), follow)
        .await
        .map_err(map_fs_error)?;
    if !resolved.grant().rights.contains(FileSystemRights::READ) {
        return Err(wit::WatchError::PermissionDenied);
    }
    let metadata = resolved
        .fs()
        .stat(resolved.path())
        .await
        .map_err(map_fs_error)?;
    let handle = watcher
        .add_watch(
            resolved.fs().watch_hub(),
            metadata.id,
            metadata.kind == NodeKind::Directory,
            mask,
            options,
        )
        .map_err(map_watch_error)?;
    Ok(handle.id())
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> wit::Host
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn create(&mut self) -> wasmtime::Result<Result<Resource<FsWatcher>, wit::WatchError>> {
        match self.fs_watch_service().create_watcher() {
            Ok(watcher) => Ok(Ok(self.table.push(watcher)?)),
            Err(error) => Ok(Err(map_watch_error(error))),
        }
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl> wit::HostWatcher
    for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
where
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    fn remove_watch(
        &mut self,
        watcher: Resource<FsWatcher>,
        watch_id: u32,
    ) -> wasmtime::Result<Result<(), wit::WatchError>> {
        let Some(id) = i32::try_from(watch_id).ok().and_then(WatchId::new) else {
            return Ok(Err(wit::WatchError::InvalidWatch));
        };
        let watcher = self.table.get(&watcher)?;
        Ok(watcher.remove_watch(id).map_err(map_watch_error))
    }

    fn try_read(
        &mut self,
        watcher: Resource<FsWatcher>,
        max_events: u32,
    ) -> wasmtime::Result<Vec<wit::FsEvent>> {
        let limit = (max_events as usize).min(MAX_WIT_EVENT_BATCH);
        let events = self.table.get(&watcher)?.drain_events(limit);
        Ok(events.into_iter().map(event_to_wit).collect())
    }

    fn drop(&mut self, watcher: Resource<FsWatcher>) -> wasmtime::Result<()> {
        let _ = self.table.delete(watcher)?;
        Ok(())
    }
}

impl<CpuImpl, Net, StorageImpl, VsockImpl, U> wit::HostWatcherWithStore<U>
    for HasSelf<StoreData<CpuImpl, Net, StorageImpl, VsockImpl>>
where
    U: 'static,
    CpuImpl: Cpu + Clone,
    Net: ComponentHostNetwork,
    StorageImpl: crate::Storage,
    VsockImpl: crate::ComponentVsockService,
{
    async fn add_watch(
        accessor: &Accessor<U, Self>,
        watcher: Resource<FsWatcher>,
        path: String,
        mask: wit::EventMask,
        options: wit::WatchOptions,
    ) -> wasmtime::Result<Result<u32, wit::WatchError>> {
        let (authority, namespace, watcher) = accessor.with(|mut access| {
            let store = access.get();
            let watcher = store.table.get(&watcher)?.clone();
            Ok::<_, wasmtime::Error>((
                store.process_authority().clone(),
                store.filesystem().clone(),
                watcher,
            ))
        })?;
        let outcome = add_watch_checked(
            &authority,
            &namespace,
            &watcher,
            &path,
            mask_from_wit(mask),
            options_from_wit(options),
        )
        .await
        .map(|id| id.get() as u32);
        Ok(outcome)
    }

    async fn read(
        accessor: &Accessor<U, Self>,
        watcher: Resource<FsWatcher>,
        max_events: u32,
    ) -> wasmtime::Result<Vec<wit::FsEvent>> {
        let watcher = accessor.with(|mut access| {
            Ok::<_, wasmtime::Error>(access.get().table.get(&watcher)?.clone())
        })?;
        let limit = (max_events as usize).min(MAX_WIT_EVENT_BATCH);
        let events = watcher.read_events(limit).await;
        Ok(events.into_iter().map(event_to_wit).collect())
    }
}

#[cfg(test)]
mod tests {
    use futures_lite::future::block_on;
    use helios_hal::fs::{FileSystem, FileSystemRights, FsPath, OpenFlags};

    use super::*;
    use crate::test_support::UnsupportedStorage;
    use crate::vfs::{
        BOOT_DEVICE, MemoryFs, MountGrant, MountSharing, MountTable, MountedFs, Namespace,
    };
    use crate::{
        BootFs, DirectoryAuthorityRights, DirectoryPreopen, EmbeddedBootFs, FsWatchService,
    };

    fn test_namespace() -> (Namespace<UnsupportedStorage>, MemoryFs) {
        let boot = BootFs::new(EmbeddedBootFs::empty(), BOOT_DEVICE);
        let table = MountTable::<UnsupportedStorage>::new(boot, 1);
        let ns = Namespace::new(table);
        let mem = MemoryFs::new(ns.table().allocate_device());
        ns.table()
            .mount(
                "/work",
                MountedFs::Memory(mem.clone()),
                MountGrant {
                    rights: FileSystemRights::READ | FileSystemRights::WRITE,
                    sharing: MountSharing::Shared,
                },
            )
            .expect("mount /work");
        (ns, mem)
    }

    #[test]
    fn wit_watch_enforces_directory_read_authority_and_symlink_floor() {
        let (ns, mem) = test_namespace();
        let service = FsWatchService::default();

        block_on(async {
            let payer = crate::StoragePayer::for_test();
            mem.create_directory(FsPath::new("sub").unwrap(), 1, &payer)
                .await
                .expect("mkdir sub");
            mem.open(
                FsPath::new("sub/file").unwrap(),
                OpenFlags::CREATE,
                1,
                &payer,
            )
            .await
            .expect("create sub/file");
            mem.symlink("../secret", FsPath::new("sub/escape").unwrap(), 1, &payer)
                .await
                .expect("create escape symlink");

            // 1. No directory authority -> PermissionDenied.
            let empty_auth = ProcessAuthority::empty();
            let w_denied = service.create_watcher().expect("watcher");
            assert_eq!(
                add_watch_checked(
                    &empty_auth,
                    &ns,
                    &w_denied,
                    "/work/sub",
                    FsEventMask::CREATE,
                    WatchOptions::default(),
                )
                .await,
                Err(wit::WatchError::PermissionDenied)
            );

            // 2. Write-only directory authority (no READ) -> PermissionDenied.
            let mut write_only = ProcessAuthority::empty();
            write_only.insert_directory_preopen(
                DirectoryPreopen::new(
                    "/work",
                    "/work",
                    DirectoryAuthorityRights::WRITE | DirectoryAuthorityRights::MUTATE_DIRECTORY,
                )
                .expect("preopen"),
            );
            assert_eq!(
                add_watch_checked(
                    &write_only,
                    &ns,
                    &w_denied,
                    "/work/sub",
                    FsEventMask::CREATE,
                    WatchOptions::default(),
                )
                .await,
                Err(wit::WatchError::PermissionDenied)
            );

            // 3. Read-granted directory succeeds and receives events.
            let mut read_auth = ProcessAuthority::empty();
            read_auth.insert_directory_preopen(
                DirectoryPreopen::new("/work/sub", "/work/sub", DirectoryAuthorityRights::READ)
                    .expect("preopen"),
            );
            let watcher = service.create_watcher().expect("watcher");
            let wd = add_watch_checked(
                &read_auth,
                &ns,
                &watcher,
                "/work/sub",
                FsEventMask::CREATE,
                WatchOptions {
                    only_dir: true,
                    ..WatchOptions::default()
                },
            )
            .await
            .expect("read-granted watch succeeds");

            mem.open(
                FsPath::new("sub/created").unwrap(),
                OpenFlags::CREATE,
                2,
                &payer,
            )
            .await
            .expect("create child");
            let events = watcher.drain_events(4);
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].watch, Some(wd));
            assert_eq!(events[0].mask, FsEventMask::CREATE);
            assert_eq!(events[0].name, "created");

            // 4. Symlink escaping the read-granted floor `/work/sub` -> PermissionDenied.
            assert_eq!(
                add_watch_checked(
                    &read_auth,
                    &ns,
                    &watcher,
                    "/work/sub/escape",
                    FsEventMask::ATTRIB,
                    WatchOptions::default(),
                )
                .await,
                Err(wit::WatchError::PermissionDenied)
            );

            // 5. DONT_FOLLOW watches the symlink node itself inside `/work/sub`.
            let sym_wd = add_watch_checked(
                &read_auth,
                &ns,
                &watcher,
                "/work/sub/escape",
                FsEventMask::DELETE_SELF,
                WatchOptions {
                    dont_follow: true,
                    ..WatchOptions::default()
                },
            )
            .await
            .expect("dont_follow watches symlink itself");
            assert_ne!(sym_wd, wd);

            // 6. Unmount delivers UNMOUNT + IGNORED through WIT watcher.
            ns.table().unmount("/work").await.expect("unmount");
            let umount_events = watcher.drain_events(8);
            assert!(
                umount_events
                    .iter()
                    .any(|e| { e.watch == Some(wd) && e.mask == FsEventMask::UNMOUNT })
            );
            assert!(
                umount_events
                    .iter()
                    .any(|e| { e.watch == Some(wd) && e.mask == FsEventMask::IGNORED })
            );
        });
    }
}
