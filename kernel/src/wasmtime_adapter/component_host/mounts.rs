//! `helios:system/mounts` for the component host.
//!
//! A request runs under the caller's process authority: the kernel turns
//! it into a mount capability ([`crate::MountCap`]) before it touches the
//! mount table, so a program without the mount right, or without
//! mutate-directory authority over the point, changes nothing.
//!
//! # Concurrency contract
//!
//! The store hands over the caller's authority, its namespace and the
//! host-share client, then is released; the mount itself runs under the
//! mount table's own contract (a writer lock held to publish a slot, and
//! an unmount that yields until the slot's readers drain).

use alloc::format;
use alloc::string::String;

use helios_btrfs::write::CompressionPolicy;
use helios_hal::cpu::Cpu;
use helios_hal::fs::BlockSerial;
use wasmtime::component::{Accessor, HasSelf, Linker};

use super::{StoreData, program_bindings};
use crate::{
    ComponentHostNetwork, ErofsError, MountError, MountRequestError, MountSharing, MountSource,
};

/// The kind of refusal the guest sees, and the detail it reads.
fn refusal(error: &MountRequestError) -> (RefusalKind, String) {
    let kind = match error {
        MountRequestError::Authority(_) | MountRequestError::ReadOnlyDisk { .. } => {
            RefusalKind::PermissionDenied
        }
        MountRequestError::HostShareUnavailable
        | MountRequestError::InvalidSerial(_)
        | MountRequestError::DiskUnavailable { .. } => RefusalKind::Unavailable,
        MountRequestError::Erofs {
            error: ErofsError::Device(_),
            ..
        } => RefusalKind::Io,
        MountRequestError::Erofs {
            error: ErofsError::Checksum { .. } | ErofsError::Format(_),
            ..
        } => RefusalKind::InvalidFilesystem,
        MountRequestError::Btrfs {
            error: crate::vfs::BtrfsMountError::Read(helios_btrfs::Error::Io { .. }),
            ..
        } => RefusalKind::Io,
        MountRequestError::Btrfs {
            error: crate::vfs::BtrfsMountError::Busy,
            ..
        } => RefusalKind::Busy,
        MountRequestError::Btrfs {
            error: crate::vfs::BtrfsMountError::Compression(_),
            ..
        }
        | MountRequestError::CompressionOption(_)
        | MountRequestError::CompressionUnsupported
        | MountRequestError::CommitUnsupported
        | MountRequestError::MaxInlineUnsupported => RefusalKind::InvalidOption,
        MountRequestError::Btrfs { .. } => RefusalKind::InvalidFilesystem,
        MountRequestError::Mount(MountError::InvalidPoint(_) | MountError::RootKind) => {
            RefusalKind::InvalidPoint
        }
        MountRequestError::Mount(MountError::AlreadyMounted(_)) => RefusalKind::AlreadyMounted,
        MountRequestError::Mount(MountError::NotMounted(_)) => RefusalKind::NotMounted,
        MountRequestError::Mount(MountError::Busy(_)) => RefusalKind::Busy,
        MountRequestError::Mount(MountError::TableFull) => RefusalKind::TableFull,
        MountRequestError::Mount(MountError::Filesystem { .. }) => RefusalKind::InvalidPath,
    };
    (kind, format!("{error}"))
}

enum RefusalKind {
    PermissionDenied,
    InvalidPoint,
    AlreadyMounted,
    NotMounted,
    Busy,
    TableFull,
    Unavailable,
    InvalidPath,
    InvalidFilesystem,
    Io,
    InvalidOption,
}

/// The source a request names, or the refusal of a disk serial no disk
/// can report.
fn disk_source(serial: String) -> Result<MountSource, MountRequestError> {
    BlockSerial::new(serial.as_bytes())
        .map(|serial| MountSource::Disk { serial })
        .ok_or(MountRequestError::InvalidSerial(serial))
}

macro_rules! impl_mount_bindings {
    ($bindings:ident, $module:ident, $add_to_linker:ident) => {
        mod $module {
            use super::*;
            use $bindings::helios::system::mounts as wit;

            fn mount_error(error: &MountRequestError) -> wit::MountError {
                let (kind, detail) = refusal(error);
                wit::MountError {
                    kind: match kind {
                        RefusalKind::PermissionDenied => wit::MountErrorKind::PermissionDenied,
                        RefusalKind::InvalidPoint => wit::MountErrorKind::InvalidPoint,
                        RefusalKind::AlreadyMounted => wit::MountErrorKind::AlreadyMounted,
                        RefusalKind::NotMounted => wit::MountErrorKind::NotMounted,
                        RefusalKind::Busy => wit::MountErrorKind::Busy,
                        RefusalKind::TableFull => wit::MountErrorKind::TableFull,
                        RefusalKind::Unavailable => wit::MountErrorKind::Unavailable,
                        RefusalKind::InvalidPath => wit::MountErrorKind::InvalidPath,
                        RefusalKind::InvalidFilesystem => wit::MountErrorKind::InvalidFilesystem,
                        RefusalKind::Io => wit::MountErrorKind::Io,
                        RefusalKind::InvalidOption => wit::MountErrorKind::InvalidOption,
                    },
                    detail,
                }
            }

            fn mount_source(source: wit::MountSource) -> Result<MountSource, MountRequestError> {
                Ok(match source {
                    wit::MountSource::Memory => MountSource::Memory,
                    wit::MountSource::BootImage => MountSource::BootImage,
                    wit::MountSource::HostShare => MountSource::HostShare,
                    wit::MountSource::Disk(serial) => return disk_source(serial),
                    wit::MountSource::Btrfs(serial) => {
                        let parsed = BlockSerial::new(serial.as_bytes())
                            .ok_or(MountRequestError::InvalidSerial(serial))?;
                        MountSource::Btrfs { serial: parsed }
                    },
                })
            }

            impl<CpuImpl, Net, StorageImpl, VsockImpl> wit::Host for StoreData<CpuImpl, Net, StorageImpl, VsockImpl>
            where
                CpuImpl: Cpu + Clone,
                Net: ComponentHostNetwork,
                StorageImpl: crate::Storage,
                VsockImpl: crate::ComponentVsockService,
            {
            }

            impl<CpuImpl, Net, StorageImpl, VsockImpl, U> wit::HostWithStore<U>
                for HasSelf<StoreData<CpuImpl, Net, StorageImpl, VsockImpl>>
            where
                CpuImpl: Cpu + Clone,
                Net: ComponentHostNetwork,
                StorageImpl: crate::Storage,
                VsockImpl: crate::ComponentVsockService,
            {
                async fn mount(
                    accessor: &Accessor<U, Self>,
                    request: wit::MountRequest,
                ) -> wasmtime::Result<Result<(), wit::MountError>> {
                    let compress = match request.compress.as_deref().map(CompressionPolicy::parse) {
                        None => None,
                        Some(Ok(policy)) => policy,
                        Some(Err(error)) => {
                            let error = MountRequestError::from(error);
                            tracing::debug!(%error, path = %request.path, "mount refused");
                            return Ok(Err(mount_error(&error)));
                        }
                    };
                    let (authority, namespace, runtime_state, write, spawner, timer) =
                        accessor.with(|mut access| {
                            let store = access.get();
                            (
                                store.process_authority().clone(),
                                store.filesystem().clone(),
                                store.runtime_state.clone(),
                                crate::vfs::BtrfsWriteOptions {
                                    entropy: store.runtime_state.root_entropy_handle().clone(),
                                    concurrency: core::num::NonZeroUsize::new(
                                        store.cpu.processor_count(),
                                    )
                                    .expect("a machine has at least one processor"),
                                    compress,
                                    commit: request.commit.map(|seconds| {
                                        crate::vfs::CommitPolicy::machine_default()
                                            .with_commit_option(seconds)
                                    }),
                                    max_inline: request.max_inline,
                                    now: store.now_nanos(),
                                },
                                store.spawner().launch_spawner().clone(),
                                store.timer(),
                            )
                        });
                    let mut reconcile_cwasm_cache = false;
                    let mount_now = write.now;
                    let outcome = match mount_source(request.source) {
                        Ok(source) => {
                            if matches!(
                                source,
                                MountSource::Disk { .. } | MountSource::Btrfs { .. }
                            ) {
                                runtime_state.wait_for_block_discovery().await;
                            }
                            let attached = runtime_state.attached_storage();
                            let sharing = match request.sharing {
                                wit::MountSharing::Private => MountSharing::Private,
                                wit::MountSharing::Shared => MountSharing::Shared,
                            };
                            let point = request.path.as_str();
                            reconcile_cwasm_cache = matches!(source, MountSource::Btrfs { .. })
                                && !request.read_only
                                && sharing == MountSharing::Shared
                                && crate::within_directory(
                                    point,
                                    crate::PERSISTENT_CWASM_CACHE_DIR,
                                );
                            crate::exec::box_outlined(|| {
                                crate::request_mount(
                                    &authority,
                                    &namespace,
                                    attached,
                                    crate::MountRequest {
                                        source,
                                        point,
                                        read_only: request.read_only,
                                        sharing,
                                        write,
                                    },
                                )
                            })
                            .await
                        }
                        Err(error) => Err(error),
                    };
                    let outcome = outcome.map(|service| {
                        if let Some(service) = service {
                            // Construct `BtrfsService::run` on the detached executor
                            // task rather than the caller's fiber stack.
                            spawner.spawn_detached(async move {
                                crate::exec::box_outlined(|| service.run(timer)).await;
                            });
                        }
                    });
                    if outcome.is_ok()
                        && reconcile_cwasm_cache
                        && let Some(program_service) = runtime_state.program_service()
                    {
                        crate::exec::box_outlined(|| {
                            program_service
                                .attach_and_reconcile_cwasm_cache(namespace.clone(), mount_now)
                        })
                        .await;
                    }
                    Ok(outcome.map_err(|error| {
                        tracing::debug!(%error, path = %request.path, "mount refused");
                        mount_error(&error)
                    }))
                }

                async fn unmount(
                    accessor: &Accessor<U, Self>,
                    path: String,
                ) -> wasmtime::Result<Result<(), wit::MountError>> {
                    let (authority, namespace, runtime_state) = accessor.with(|mut access| {
                        let store = access.get();
                        (
                            store.process_authority().clone(),
                            store.filesystem().clone(),
                            store.runtime_state.clone(),
                        )
                    });
                    let outcome = crate::request_unmount(&authority, &namespace, &path).await;
                    if outcome.is_ok()
                        && crate::within_directory(&path, crate::PERSISTENT_CWASM_CACHE_DIR)
                        && let Some(program_service) = runtime_state.program_service()
                    {
                        program_service.detach_cwasm_cache(
                            &namespace,
                            runtime_state.root_namespace().clone(),
                        );
                    }
                    Ok(outcome.map_err(|error| {
                        tracing::debug!(%error, path = %path, "unmount refused");
                        mount_error(&error)
                    }))
                }
            }

            pub(in crate::wasmtime_adapter::component_host) fn add_to_linker<
                CpuImpl,
                Net,
                StorageImpl,
                VsockImpl,
            >(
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
        }

        pub(super) use $module::add_to_linker as $add_to_linker;
    };
}

impl_mount_bindings!(
    program_bindings,
    program_mounts,
    add_mounts_to_program_linker
);
