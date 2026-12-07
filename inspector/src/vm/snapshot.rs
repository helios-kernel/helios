//! VM snapshot manifest, pre-flight refusals, and QEMU migration helpers.
//!
//! A snapshot directory holds:
//! - `state`: QEMU's outgoing migration stream (`migrate file:<dir>/state`)
//! - `data.img`: copy of the guest scratch disk taken while vCPUs are stopped
//! - `edk2-<arch>-vars.fd`: copy of the UEFI firmware variable store (when UEFI)
//! - optional `hibernate.img`, `disks/disk<N>.img`, and `tpm/` copies
//! - `snapshot-vm.json`: typed manifest recording the exact hardware topology
//!   and SHA-256 digests of the kernel and bootfs so `--restore` reproduces the
//!   machine faithfully and refuses mismatched checkouts before starting QEMU.

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::network::VmNetworkFile;
use super::qmp::{QmpClient, QmpError};
use super::tpm::VmTpmBackend;
use super::{
    HostShareAccess, KernelBuildProfile, VirtioDeviceProfile, VmArch, VmAudioDev, VmConfigError,
    VmDisplayBackend, VmGpuRenderer, VmGuestRam, VmProfile, VmRendererConfig, VmRpcTransport,
    VmRuntimeError, VmSessionError, VmSoundProfile, arch_label, check_socket_path,
    keep_off_the_terminal, poll_for_socket_with_timeout, unix_endpoint,
};

pub(super) const SNAPSHOT_MANIFEST_VERSION: u32 = 1;
pub(super) const SNAPSHOT_MANIFEST_FILE: &str = "snapshot-vm.json";
pub(super) const SNAPSHOT_STATE_FILE: &str = "state";
pub(super) const SNAPSHOT_DATA_DISK_FILE: &str = "data.img";
pub(super) const SNAPSHOT_HIBERNATE_DISK_FILE: &str = "hibernate.img";
pub(super) const SNAPSHOT_EXTRA_DISKS_DIR: &str = "disks";
pub(super) const SNAPSHOT_TPM_DIR: &str = "tpm";
pub(super) const MIGRATION_TIMEOUT: Duration = Duration::from_secs(120);
const VIRTIO_SND_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const SHA256_BUF_BYTES: usize = 64 * 1024;

/// One `--disk` attachment recorded in [`SnapshotVmManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct SnapshotDiskEntry {
    pub(super) serial: String,
    pub(super) readonly: bool,
    pub(super) source: PathBuf,
    /// Relative path inside the snapshot directory for writable disks copied at
    /// snapshot time so repeated `--restore` runs stay isolated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) snapshot_file: Option<String>,
}

/// Typed manifest written to `<dir>/snapshot-vm.json` by `helios vm ... snapshot <dir>`
/// and validated by `helios vm --restore <dir>` before starting QEMU.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct SnapshotVmManifest {
    pub(super) version: u32,
    pub(super) arch: VmArch,
    pub(super) build_kind: KernelBuildProfile,
    #[serde(default)]
    pub(super) kernel_features: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) profile_use_digest: Option<String>,
    #[serde(default)]
    pub(super) explicit_kernel: bool,
    #[serde(default)]
    pub(super) explicit_bootfs: bool,
    pub(super) qemu_bin: PathBuf,
    pub(super) kernel: PathBuf,
    pub(super) kernel_sha256: String,
    pub(super) bootfs: PathBuf,
    pub(super) bootfs_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) uefi_image: Option<PathBuf>,
    pub(super) data_disk_file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) edk2_vars_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) hibernate_disk_file: Option<String>,
    pub(super) smp: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) max_processors: Option<u16>,
    pub(super) memory: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) numa_nodes: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) numa_distance: Option<u8>,
    pub(super) guest_ram: VmGuestRam,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) bios: Option<String>,
    pub(super) baud: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) cpu: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) accel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) shared_dir: Option<PathBuf>,
    pub(super) shared_dir_access: HostShareAccess,
    pub(super) data_disk_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) hibernate_disk_bytes: Option<u64>,
    #[serde(default)]
    pub(super) disks: Vec<SnapshotDiskEntry>,
    #[serde(default)]
    pub(super) qemu_arg: Vec<String>,
    pub(super) acpi: bool,
    pub(super) iommu: bool,
    pub(super) mte: bool,
    pub(super) desktop: bool,
    #[serde(default)]
    pub(super) gui: bool,
    pub(super) display: VmDisplayBackend,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) renderer: Option<VmRendererConfig>,
    pub(super) audiodev: VmAudioDev,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) tpm: Option<VmTpmBackend>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) tpm_state_dir: Option<String>,
    pub(super) virtio_devices: VirtioDeviceProfile,
    pub(super) rpc_transport: VmRpcTransport,
    pub(super) vsock_cid: u32,
    pub(super) network: VmNetworkFile,
    pub(super) generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) machine_public_key: Option<[u8; 32]>,
}

/// Resolved snapshot artifacts validated by `resolve_restore` and consumed by
/// `VmRuntime::spawn` and `connect_and_run` without mutating the snapshot dir.
#[derive(Debug, Clone)]
pub(super) struct ResolvedRestore {
    pub(super) state_path: PathBuf,
    pub(super) data_disk_source: PathBuf,
    pub(super) edk2_vars_source: Option<PathBuf>,
    pub(super) hibernate_disk_source: Option<PathBuf>,
    pub(super) tpm_state_source: Option<PathBuf>,
    /// `(disk_index, snapshot_copy_path)` for writable extra disks copied into
    /// each restore's own runtime directory.
    pub(super) writable_disk_sources: Vec<(usize, PathBuf)>,
    pub(super) pre_snapshot_generation: u64,
    pub(super) machine_public_key: Option<[u8; 32]>,
}

/// Validates static snapshot pre-flight conditions before building or starting QEMU:
/// - architecture must expose a VM generation ID device (`vmgenid`)
/// - no device QEMU statically cannot migrate (`virgl`, `rutabaga`, `vhost-vsock`)
pub(super) fn validate_snapshot_preflight(
    profile: &VmProfile,
    renderer: Option<&VmRendererConfig>,
    rpc_transport: VmRpcTransport,
) -> Result<(), VmConfigError> {
    if !profile.vm_generation_id {
        return Err(VmConfigError::SnapshotNoGenerationId {
            arch: arch_label(profile.arch),
        });
    }
    if let Some(renderer) = renderer {
        let device = match renderer.kind {
            VmGpuRenderer::Gl => "virtio-gpu-gl (virgl)",
            VmGpuRenderer::Rutabaga => "virtio-gpu-rutabaga (rutabaga)",
        };
        return Err(VmConfigError::SnapshotUnmigratableDevice {
            device,
            reason: "QEMU does not support migrating 3D GPU renderers".to_owned(),
        });
    }
    if rpc_transport == VmRpcTransport::Vsock {
        return Err(VmConfigError::SnapshotUnmigratableDevice {
            device: "vhost-vsock",
            reason: "QEMU marks vhost-vsock unmigratable".to_owned(),
        });
    }
    Ok(())
}

/// Refuses snapshotting a guest that reported no VM generation ID from
/// `helios:system/snapshot.snapshot-hold.has-generation-id`.
pub(super) fn check_guest_has_generation_id(has_generation_id: bool) -> Result<(), VmSessionError> {
    if !has_generation_id {
        return Err(VmSessionError::SnapshotGuestMissingGenerationId);
    }
    Ok(())
}

/// Computes the lowercase hex SHA-256 digest of a file on disk.
pub(super) fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; SHA256_BUF_BYTES];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

/// Verifies that the checkout's `kernel` or `bootfs` file matches the SHA-256
/// recorded in the snapshot manifest, refusing before QEMU starts.
pub(super) fn verify_checkout_artifact(
    kind: &'static str,
    path: &Path,
    expected_sha256: &str,
) -> Result<(), VmConfigError> {
    let actual =
        sha256_file(path).map_err(|source| VmConfigError::RestoreCheckoutArtifactMissing {
            kind,
            path: path.display().to_string(),
            source,
        })?;
    if actual != expected_sha256 {
        return Err(VmConfigError::RestoreArtifactMismatch {
            kind,
            path: path.display().to_string(),
            expected: expected_sha256.to_owned(),
            actual,
        });
    }
    Ok(())
}

/// Builds QEMU's `file:<path>` migration URI for `path`.
pub(super) fn file_migration_uri(path: &Path) -> Result<String, VmRuntimeError> {
    let text = path
        .to_str()
        .ok_or_else(|| VmRuntimeError::OptionPathNotUtf8 {
            path: path.display().to_string(),
        })?;
    Ok(format!("file:{text}"))
}

/// Reads and decodes `<dir>/snapshot-vm.json`, checking its manifest version.
pub(super) fn read_manifest(dir: &Path) -> Result<SnapshotVmManifest, VmConfigError> {
    let manifest_path = dir.join(SNAPSHOT_MANIFEST_FILE);
    let bytes = fs::read(&manifest_path).map_err(|source| VmConfigError::ReadSnapshotManifest {
        path: manifest_path.display().to_string(),
        source,
    })?;
    let manifest: SnapshotVmManifest =
        serde_json::from_slice(&bytes).map_err(|source| VmConfigError::DecodeSnapshotManifest {
            path: manifest_path.display().to_string(),
            source,
        })?;
    if manifest.version != SNAPSHOT_MANIFEST_VERSION {
        return Err(VmConfigError::UnsupportedSnapshotManifestVersion {
            path: manifest_path.display().to_string(),
            version: manifest.version,
        });
    }
    Ok(manifest)
}

/// Atomically writes `<dir>/snapshot-vm.json` using serde JSON serialization.
pub(super) fn write_manifest(
    dir: &Path,
    manifest: &SnapshotVmManifest,
) -> Result<(), VmRuntimeError> {
    let manifest_path = dir.join(SNAPSHOT_MANIFEST_FILE);
    let temp_path = dir.join(format!(
        ".{SNAPSHOT_MANIFEST_FILE}.{}.tmp",
        std::process::id()
    ));
    let bytes = serde_json::to_vec_pretty(manifest).map_err(|source| {
        VmRuntimeError::EncodeSnapshotManifest {
            path: manifest_path.display().to_string(),
            source,
        }
    })?;
    fs::write(&temp_path, bytes).map_err(|source| VmRuntimeError::WriteSnapshotManifest {
        path: manifest_path.display().to_string(),
        source,
    })?;
    fs::rename(&temp_path, &manifest_path).map_err(|source| {
        let _ = fs::remove_file(&temp_path);
        VmRuntimeError::WriteSnapshotManifest {
            path: manifest_path.display().to_string(),
            source,
        }
    })
}

/// Recursively copies a directory tree (used for isolating TPM state on snapshot/restore).
pub(super) fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if file_type.is_file() {
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

/// Probes `qemu_bin` before any build or guest boot to verify whether this
/// QEMU binary allows migrating `virtio-snd`.
///
/// QEMU 8.2 marks `virtio-sound-pci` unmigratable (`VMSTATE_UNMIGRATABLE`),
/// while newer releases may lift the blocker. Probing a minimal paused `q35`
/// instance directly through QMP (`query-migrate` blocked reasons and a probe
/// `migrate file:`) detects the exact binary's capability without relying on
/// fragile version heuristics.
pub(super) fn ensure_virtio_snd_migratable(
    qemu_bin: &Path,
    sound: VmSoundProfile,
) -> Result<(), VmConfigError> {
    let sound_device = match sound {
        VmSoundProfile::VirtioSoundMmio => "virtio-sound-device",
        VmSoundProfile::VirtioSoundPci => "virtio-sound-pci",
    };
    let probe_dir = tempfile::Builder::new()
        .prefix("helios-snd-probe-")
        .tempdir()
        .map_err(|source| VmConfigError::SnapshotUnmigratableDevice {
            device: "virtio-snd",
            reason: format!("failed to create QEMU migration probe directory: {source}"),
        })?;
    let qmp_socket = probe_dir.path().join("qmp.sock");
    check_socket_path(&qmp_socket).map_err(|error| VmConfigError::SnapshotUnmigratableDevice {
        device: "virtio-snd",
        reason: error.to_string(),
    })?;
    let qmp_arg = unix_endpoint(probe_dir.path(), "qmp.sock").map_err(|error| {
        VmConfigError::SnapshotUnmigratableDevice {
            device: "virtio-snd",
            reason: error.to_string(),
        }
    })?;
    let probe_state = probe_dir.path().join("probe.state");
    let stderr_log = probe_dir.path().join("qemu.stderr");
    let stderr_file = fs::File::create(&stderr_log).map_err(|source| {
        VmConfigError::SnapshotUnmigratableDevice {
            device: "virtio-snd",
            reason: format!("failed to create probe log: {source}"),
        }
    })?;

    let mut qemu = Command::new(qemu_bin);
    qemu.arg("-machine")
        .arg("q35")
        .arg("-m")
        .arg("16M")
        .arg("-S")
        .arg("-display")
        .arg("none")
        .arg("-monitor")
        .arg("none")
        .arg("-nodefaults")
        .arg("-audiodev")
        .arg("none,id=audio0")
        .arg("-device")
        .arg(format!("{sound_device},audiodev=audio0"))
        .arg("-qmp")
        .arg(qmp_arg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file));
    keep_off_the_terminal(&mut qemu);

    let mut child = qemu
        .spawn()
        .map_err(|source| VmConfigError::SnapshotUnmigratableDevice {
            device: "virtio-snd",
            reason: format!(
                "failed to spawn {} for migration probe: {source}",
                qemu_bin.display()
            ),
        })?;

    let probe_result = (|| -> Result<(), VmConfigError> {
        match poll_for_socket_with_timeout(&qmp_socket, VIRTIO_SND_PROBE_TIMEOUT, || {
            child.try_wait()
        }) {
            Ok(super::SocketWait::Ready) => {}
            Ok(super::SocketWait::Exited) => {
                let stderr = fs::read_to_string(&stderr_log).unwrap_or_default();
                return Err(VmConfigError::SnapshotUnmigratableDevice {
                    device: "virtio-snd",
                    reason: format!(
                        "QEMU exited while probing {sound_device} migratability: {}",
                        stderr.trim()
                    ),
                });
            }
            Ok(super::SocketWait::TimedOut) => {
                return Err(VmConfigError::SnapshotUnmigratableDevice {
                    device: "virtio-snd",
                    reason: format!(
                        "timed out waiting for QEMU QMP socket while probing {sound_device} migratability"
                    ),
                });
            }
            Err(source) => {
                return Err(VmConfigError::SnapshotUnmigratableDevice {
                    device: "virtio-snd",
                    reason: format!("failed to poll QEMU migration probe: {source}"),
                });
            }
        }

        let mut qmp = QmpClient::connect(&qmp_socket).map_err(|error| {
            VmConfigError::SnapshotUnmigratableDevice {
                device: "virtio-snd",
                reason: format!("QMP handshake failed while probing {sound_device}: {error}"),
            }
        })?;
        let check = check_qmp_virtio_snd_migratable(&mut qmp, &probe_state);
        let _ = qmp.quit();
        check
    })();

    let _ = child.kill();
    let _ = child.wait();
    probe_result
}

/// Checks an open QMP probe session for `virtio-snd` migration blockers.
pub(super) fn check_qmp_virtio_snd_migratable(
    qmp: &mut QmpClient,
    probe_state: &Path,
) -> Result<(), VmConfigError> {
    let info = qmp
        .query_migrate()
        .map_err(|error| VmConfigError::SnapshotUnmigratableDevice {
            device: "virtio-snd",
            reason: format!("QMP query-migrate failed while probing virtio-snd: {error}"),
        })?;
    if !info.blocked_reasons.is_empty() {
        return Err(VmConfigError::SnapshotUnmigratableDevice {
            device: "virtio-snd",
            reason: info.blocked_reasons.join("; "),
        });
    }
    let uri = file_migration_uri(probe_state).map_err(|error| {
        VmConfigError::SnapshotUnmigratableDevice {
            device: "virtio-snd",
            reason: error.to_string(),
        }
    })?;
    match qmp.migrate(&uri) {
        Ok(()) => qmp
            .wait_for_migration("virtio-snd probe", VIRTIO_SND_PROBE_TIMEOUT)
            .map_err(|error| VmConfigError::SnapshotUnmigratableDevice {
                device: "virtio-snd",
                reason: error.to_string(),
            }),
        Err(QmpError::Refused { error, .. }) => {
            let reason = error
                .get("desc")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| error.to_string());
            Err(VmConfigError::SnapshotUnmigratableDevice {
                device: "virtio-snd",
                reason,
            })
        }
        Err(error) => Err(VmConfigError::SnapshotUnmigratableDevice {
            device: "virtio-snd",
            reason: error.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::time::Duration;

    use serde_json::json;

    use super::*;
    use crate::vm::{
        AARCH64_VIRT_HVF_PROFILE, AARCH64_VIRT_TCG_PROFILE, RISCV64_VM_PROFILE, X86_64_VM_PROFILE,
    };

    #[test]
    fn preflight_refuses_architectures_without_vm_generation_id() {
        for profile in [
            &AARCH64_VIRT_HVF_PROFILE,
            &AARCH64_VIRT_TCG_PROFILE,
            &RISCV64_VM_PROFILE,
        ] {
            let err = validate_snapshot_preflight(profile, None, VmRpcTransport::Serial)
                .expect_err("arch without vmgenid must be refused");
            assert!(
                matches!(err, VmConfigError::SnapshotNoGenerationId { arch } if arch == arch_label(profile.arch)),
                "unexpected error for {}: {err}",
                arch_label(profile.arch)
            );
        }
        validate_snapshot_preflight(&X86_64_VM_PROFILE, None, VmRpcTransport::Serial)
            .expect("x86-64 with serial transport passes static preflight");
    }

    #[test]
    fn preflight_refuses_unmigratable_renderers_and_vsock() {
        for (kind, expected_substr) in [
            (VmGpuRenderer::Gl, "virgl"),
            (VmGpuRenderer::Rutabaga, "rutabaga"),
        ] {
            let renderer = VmRendererConfig {
                kind,
                hostmem: VmRendererConfig::DEFAULT_HOSTMEM.to_owned(),
            };
            let err = validate_snapshot_preflight(
                &X86_64_VM_PROFILE,
                Some(&renderer),
                VmRpcTransport::Serial,
            )
            .expect_err("3D renderer must be refused before starting QEMU");
            assert!(
                matches!(err, VmConfigError::SnapshotUnmigratableDevice { device, .. } if device.contains(expected_substr)),
                "unexpected error: {err}"
            );
        }

        let err = validate_snapshot_preflight(&X86_64_VM_PROFILE, None, VmRpcTransport::Vsock)
            .expect_err("vhost-vsock must be refused before starting QEMU");
        assert!(matches!(
            err,
            VmConfigError::SnapshotUnmigratableDevice {
                device: "vhost-vsock",
                ..
            }
        ));
    }

    #[test]
    fn guest_without_generation_id_is_refused() {
        check_guest_has_generation_id(true).expect("guest with generation ID passes");
        let err = check_guest_has_generation_id(false)
            .expect_err("guest reporting no generation ID must be refused");
        assert!(matches!(
            err,
            VmSessionError::SnapshotGuestMissingGenerationId
        ));
        assert!(err.to_string().contains("generation ID"));
    }

    #[test]
    fn sha256_and_checkout_artifact_verification_detects_mismatches() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("kernel");
        fs::write(&file, b"helios-kernel-v1").unwrap();
        let digest = sha256_file(&file).unwrap();
        assert_eq!(digest.len(), 64);

        verify_checkout_artifact("kernel", &file, &digest).expect("matching digest succeeds");

        fs::write(&file, b"helios-kernel-v2").unwrap();
        let err = verify_checkout_artifact("kernel", &file, &digest)
            .expect_err("changed file must be refused");
        assert!(matches!(
            err,
            VmConfigError::RestoreArtifactMismatch { kind: "kernel", .. }
        ));

        let missing = dir.path().join("missing-bootfs");
        let err = verify_checkout_artifact("bootfs", &missing, &digest)
            .expect_err("missing file must be refused");
        assert!(matches!(
            err,
            VmConfigError::RestoreCheckoutArtifactMissing { kind: "bootfs", .. }
        ));
    }

    #[test]
    fn virtio_snd_qmp_probe_refuses_blocked_reasons_and_migrate_errors() {
        // Case 1: QEMU 8.2 reports blocked-reasons on query-migrate.
        {
            let dir = tempfile::tempdir().unwrap();
            let socket_path = dir.path().join("qmp.sock");
            let listener = UnixListener::bind(&socket_path).unwrap();
            let server = std::thread::spawn(move || {
                let (mut peer, _) = listener.accept().unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                peer.write_all(b"{\"QMP\":{\"version\":{},\"capabilities\":[]}}\n")
                    .unwrap();
                let mut reader = BufReader::new(peer.try_clone().unwrap());
                for _ in 0..2 {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                    let id = req["id"].clone();
                    let reply = match req["execute"].as_str().unwrap() {
                        "qmp_capabilities" => json!({ "return": {}, "id": id }),
                        "query-migrate" => json!({
                            "return": {
                                "blocked-reasons": ["State blocked by non-migratable device '0000:00:05.0/virtio-sound'"]
                            },
                            "id": id
                        }),
                        other => panic!("unexpected command: {other}"),
                    };
                    serde_json::to_writer(&mut peer, &reply).unwrap();
                    peer.write_all(b"\n").unwrap();
                }
            });

            let mut qmp = QmpClient::connect(&socket_path).unwrap();
            let err = check_qmp_virtio_snd_migratable(&mut qmp, &dir.path().join("probe.state"))
                .expect_err("blocked-reasons must refuse virtio-snd");
            assert!(matches!(
                err,
                VmConfigError::SnapshotUnmigratableDevice { device: "virtio-snd", ref reason }
                    if reason.contains("virtio-sound")
            ));
            server.join().unwrap();
        }

        // Case 2: QEMU omits blocked-reasons but refuses migrate with non-migratable error.
        {
            let dir = tempfile::tempdir().unwrap();
            let socket_path = dir.path().join("qmp.sock");
            let listener = UnixListener::bind(&socket_path).unwrap();
            let server = std::thread::spawn(move || {
                let (mut peer, _) = listener.accept().unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                peer.write_all(b"{\"QMP\":{\"version\":{},\"capabilities\":[]}}\n")
                    .unwrap();
                let mut reader = BufReader::new(peer.try_clone().unwrap());
                for _ in 0..3 {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                    let id = req["id"].clone();
                    let reply = match req["execute"].as_str().unwrap() {
                        "qmp_capabilities" => json!({ "return": {}, "id": id }),
                        "query-migrate" => json!({ "return": {}, "id": id }),
                        "migrate" => json!({
                            "error": {
                                "class": "GenericError",
                                "desc": "State blocked by non-migratable device 'virtio-sound'"
                            },
                            "id": id
                        }),
                        other => panic!("unexpected command: {other}"),
                    };
                    serde_json::to_writer(&mut peer, &reply).unwrap();
                    peer.write_all(b"\n").unwrap();
                }
            });

            let mut qmp = QmpClient::connect(&socket_path).unwrap();
            let err = check_qmp_virtio_snd_migratable(&mut qmp, &dir.path().join("probe.state"))
                .expect_err("migrate refusal must refuse virtio-snd");
            assert!(matches!(
                err,
                VmConfigError::SnapshotUnmigratableDevice { device: "virtio-snd", ref reason }
                    if reason.contains("virtio-sound")
            ));
            server.join().unwrap();
        }

        // Case 3: A QEMU where virtio-snd IS migratable passes the probe.
        {
            let dir = tempfile::tempdir().unwrap();
            let socket_path = dir.path().join("qmp.sock");
            let listener = UnixListener::bind(&socket_path).unwrap();
            let server = std::thread::spawn(move || {
                let (mut peer, _) = listener.accept().unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                peer.write_all(b"{\"QMP\":{\"version\":{},\"capabilities\":[]}}\n")
                    .unwrap();
                let mut reader = BufReader::new(peer.try_clone().unwrap());
                let mut query_calls = 0_u32;
                for _ in 0..4 {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                    let id = req["id"].clone();
                    let reply = match req["execute"].as_str().unwrap() {
                        "qmp_capabilities" | "migrate" => json!({ "return": {}, "id": id }),
                        "query-migrate" => {
                            query_calls += 1;
                            if query_calls == 1 {
                                json!({ "return": {}, "id": id })
                            } else {
                                json!({ "return": { "status": "completed" }, "id": id })
                            }
                        }
                        other => panic!("unexpected command: {other}"),
                    };
                    serde_json::to_writer(&mut peer, &reply).unwrap();
                    peer.write_all(b"\n").unwrap();
                }
            });

            let mut qmp = QmpClient::connect(&socket_path).unwrap();
            check_qmp_virtio_snd_migratable(&mut qmp, &dir.path().join("probe.state"))
                .expect("migratable virtio-snd passes probe");
            server.join().unwrap();
        }
    }
}
