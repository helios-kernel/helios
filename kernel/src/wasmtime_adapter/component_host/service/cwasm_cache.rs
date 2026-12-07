//! Persistent cache for plugin-compiled, kernel-signed `cwasm` artifacts.
//!
//! Raw WebAssembly programs compiled by the in-kernel compiler plugin are
//! signed with this boot's [`crate::CwasmSigningKey`] and persisted under
//! [`PERSISTENT_CWASM_CACHE_DIR`] whenever that path resolves to a writable
//! btrfs mount. On read-back, every cached file enters through the VFS as
//! [`FileContents::Written`], classifies as [`ProgramSource::SignedArtifact`],
//! and is verified against the current [`crate::CwasmSigningKey`] before it
//! can be deserialized or executed.
//!
//! # Startup reconciliation
//!
//! When a persistent btrfs filesystem covering [`PERSISTENT_CWASM_CACHE_DIR`]
//! comes up, the kernel scans the cache directory immediately and unlinks any
//! stored entry that the current signing key cannot verify (along with any
//! leftover temporary staging files or symlinks):
//! - On a platform without confidential storage (an ephemeral key changes on
//!   every boot), every entry stored by the previous boot fails verification
//!   and is removed immediately at bring-up.
//! - On a platform with confidential storage, entries signed under the
//!   unsealed key verify and remain resident for zero-compile reuse, while any
//!   tampered entry or any entry sealed under a key that can no longer be
//!   unsealed is removed at bring-up.
//!
//! # Concurrency contract
//!
//! - The active [`Namespace`] handle is guarded by a short `spin::Mutex` that
//!   is held only to clone or swap the handle, never across `.await`.
//! - Startup reconciliation takes an exclusive write lease on
//!   [`crate::RawRwLock`] (and clears an `AtomicBool` + [`crate::Notify`]
//!   barrier when triggered asynchronously at service install) so no lookup or
//!   store races ahead of the initial scrub; steady-state lookups and stores
//!   take shared read leases and proceed concurrently across all processors.
//! - No [`crate::MountHold`] is retained across operations: each lookup,
//!   store, or scrub resolves through the namespace for the duration of that
//!   operation only, so unmounting the backing btrfs filesystem succeeds
//!   cleanly once in-flight I/O finishes.
//! - Writes stage into a unique temporary file (`<hex>.tmp.<seq>`) and
//!   publish via atomic [`RenameMode::Replace`] so concurrent readers never
//!   observe a partial artifact.

use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bytes::Bytes;
use helios_artifact::{
    CWASM_MEMORY_GUARD_SIZE, CWASM_MEMORY_RESERVATION, CWASM_STACK_LIMIT_LARGE_FRAME, CwasmTarget,
    cwasm_target_code_protection, cwasm_target_guest_stack_limit_offset,
    cwasm_target_supports_wasm_simd,
};
use helios_compiler_abi::{CompileHint as CompilerAbiHint, HELIOS_COMPILER_ABI_VERSION};
use helios_hal::fs::{
    FileSystem, FileSystemRights, FilledWrite, FsError, FsPath, FsResult, NodeKind, OpenFlags,
    PreparedWrite, RenameMode, WritePosition, WriteProgress,
};
use sha2::{Digest, Sha256};
use spin::Mutex;

use super::compiler::copy_payload_and_trailer;
use super::exec::trusted_signed_payload;
use super::{AotCompileHint, ProgramSource};
use crate::wasmtime_adapter::WasmtimePrecompiledKind;
use crate::wasmtime_adapter::cwasm;
use crate::{CwasmSigningKey, FileContents, MountedFs, Namespace, Notify, RawRwLock, StoragePayer};

/// Canonical guest path on a writable persistent btrfs mount where signed
/// plugin-compiled `cwasm` artifacts are cached across boots.
pub const PERSISTENT_CWASM_CACHE_DIR: &str = "/var/cache/cwasm";

/// Domain separator for [`CwasmCacheKey::compute`].
const CWASM_CACHE_KEY_DOMAIN: &[u8] = b"helios.cwasm-cache-key.v1\0";

/// File extension of published cache entries inside [`PERSISTENT_CWASM_CACHE_DIR`].
const CACHE_ENTRY_SUFFIX: &str = ".cwasm";

/// Substring distinguishing staged temporary files written before atomic rename.
const TEMP_ENTRY_MARKER: &str = ".tmp.";

/// Content-addressed key for one compiled `cwasm` entry.
///
/// Binds the SHA-256 of the raw wasm input, the compiler plugin's SHA-256
/// identity, the compiler ABI version, the compilation hint, and every target
/// and code-generation flag that affects the emitted machine code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CwasmCacheKey {
    digest: [u8; 32],
}

impl CwasmCacheKey {
    pub(crate) fn compute(
        input_wasm: &[u8],
        compiler_identity: &[u8; 32],
        target: CwasmTarget<'_>,
        hint: AotCompileHint,
    ) -> Self {
        let input_sha256: [u8; 32] = Sha256::digest(input_wasm).into();
        let abi_hint = match hint {
            AotCompileHint::Balanced => CompilerAbiHint::Balanced,
            AotCompileHint::Performance => CompilerAbiHint::Performance,
        };
        let triple = target.triple();
        let level = target.level().name();
        let protection = cwasm_target_code_protection(triple);

        let mut hasher = Sha256::new();
        hasher.update(CWASM_CACHE_KEY_DOMAIN);
        hasher.update(input_sha256);
        hasher.update(compiler_identity);
        hasher.update(HELIOS_COMPILER_ABI_VERSION.to_le_bytes());
        hasher.update(u32::from(abi_hint).to_le_bytes());
        update_len_prefixed(&mut hasher, triple.as_bytes());
        update_len_prefixed(&mut hasher, level.as_bytes());
        let flag_count = u32::try_from(target.cranelift_flags().count())
            .expect("target cranelift flag count fits in u32");
        hasher.update(flag_count.to_le_bytes());
        for flag in target.cranelift_flags() {
            update_len_prefixed(&mut hasher, flag.as_bytes());
        }
        hasher.update([u8::from(cwasm_target_supports_wasm_simd(triple))]);
        match cwasm_target_guest_stack_limit_offset(triple) {
            Some(offset) => {
                hasher.update([1]);
                hasher.update(offset.to_le_bytes());
            }
            None => hasher.update([0]),
        }
        hasher.update([
            u8::from(protection.return_addresses_signed),
            u8::from(protection.branch_targets_identified),
        ]);
        hasher.update(CWASM_MEMORY_RESERVATION.to_le_bytes());
        hasher.update(CWASM_MEMORY_GUARD_SIZE.to_le_bytes());
        hasher.update(CWASM_STACK_LIMIT_LARGE_FRAME.to_le_bytes());

        Self {
            digest: hasher.finalize().into(),
        }
    }

    /// The lowercase hex filename `<64-hex>.cwasm` inside [`PERSISTENT_CWASM_CACHE_DIR`].
    pub(crate) fn file_name(&self) -> String {
        let mut name = String::with_capacity(64 + CACHE_ENTRY_SUFFIX.len());
        for byte in self.digest {
            let _ = write!(name, "{byte:02x}");
        }
        name.push_str(CACHE_ENTRY_SUFFIX);
        name
    }

    /// The full guest path `/var/cache/cwasm/<64-hex>.cwasm`.
    pub(crate) fn absolute_path(&self) -> String {
        let file_name = self.file_name();
        let mut path =
            String::with_capacity(PERSISTENT_CWASM_CACHE_DIR.len() + 1 + file_name.len());
        path.push_str(PERSISTENT_CWASM_CACHE_DIR);
        path.push('/');
        path.push_str(&file_name);
        path
    }

    /// A unique temporary staging filename inside [`PERSISTENT_CWASM_CACHE_DIR`].
    fn temp_file_name(&self, seq: u64) -> String {
        let mut name = String::with_capacity(1 + 64 + TEMP_ENTRY_MARKER.len() + 20);
        name.push('.');
        for byte in self.digest {
            let _ = write!(name, "{byte:02x}");
        }
        let _ = write!(name, "{TEMP_ENTRY_MARKER}{seq}");
        name
    }
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("cache key component length fits in u32");
    hasher.update(len.to_le_bytes());
    hasher.update(bytes);
}

fn is_temp_entry_name(name: &str) -> bool {
    name.starts_with('.') && name.contains(TEMP_ENTRY_MARKER)
}

/// Summary of one startup reconciliation pass over [`PERSISTENT_CWASM_CACHE_DIR`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CwasmCacheScrubReport {
    /// Stored `.cwasm` entries that verified against the current signing key and were kept.
    pub kept: usize,
    /// Stored entries that failed verification (or were unexpected symlinks) and were removed.
    pub removed: usize,
    /// Leftover temporary staging files removed.
    pub temp_removed: usize,
}

/// Cumulative counters for the machine's persistent `cwasm` cache.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CwasmCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub stores: u64,
    pub invalid_on_read: u64,
    pub scrub_runs: u64,
    pub scrub_kept: u64,
    pub scrub_removed: u64,
    pub scrub_temp_removed: u64,
}

struct AtomicCacheCounters {
    hits: AtomicU64,
    misses: AtomicU64,
    stores: AtomicU64,
    invalid_on_read: AtomicU64,
    scrub_runs: AtomicU64,
    scrub_kept: AtomicU64,
    scrub_removed: AtomicU64,
    scrub_temp_removed: AtomicU64,
}

impl AtomicCacheCounters {
    const fn new() -> Self {
        Self {
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            stores: AtomicU64::new(0),
            invalid_on_read: AtomicU64::new(0),
            scrub_runs: AtomicU64::new(0),
            scrub_kept: AtomicU64::new(0),
            scrub_removed: AtomicU64::new(0),
            scrub_temp_removed: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> CwasmCacheStats {
        CwasmCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            stores: self.stores.load(Ordering::Relaxed),
            invalid_on_read: self.invalid_on_read.load(Ordering::Relaxed),
            scrub_runs: self.scrub_runs.load(Ordering::Relaxed),
            scrub_kept: self.scrub_kept.load(Ordering::Relaxed),
            scrub_removed: self.scrub_removed.load(Ordering::Relaxed),
            scrub_temp_removed: self.scrub_temp_removed.load(Ordering::Relaxed),
        }
    }
}

/// Machine-wide persistent `cwasm` cache owned by [`super::UserProgramService`].
pub(super) struct PersistentCwasmCache<StorageImpl: crate::Storage> {
    namespace: Mutex<Namespace<StorageImpl>>,
    reconcile_pending: AtomicBool,
    reconcile_done: Notify,
    reconcile_lock: RawRwLock,
    next_tmp_seq: AtomicU64,
    counters: AtomicCacheCounters,
}

impl<StorageImpl: crate::Storage> PersistentCwasmCache<StorageImpl> {
    pub(super) fn new(namespace: Namespace<StorageImpl>) -> Self {
        Self {
            namespace: Mutex::new(namespace),
            reconcile_pending: AtomicBool::new(false),
            reconcile_done: Notify::new(),
            reconcile_lock: RawRwLock::new(),
            next_tmp_seq: AtomicU64::new(1),
            counters: AtomicCacheCounters::new(),
        }
    }

    /// Returns `true` when [`PERSISTENT_CWASM_CACHE_DIR`] currently resolves to
    /// a writable persistent btrfs mount in the active namespace.
    pub(super) fn has_persistent_mount(&self) -> bool {
        let namespace = self.namespace.lock().clone();
        namespace_has_persistent_mount(&namespace)
    }

    /// Marks an asynchronous startup reconciliation task as in flight so any
    /// lookup or store waits until it finishes.
    pub(super) fn mark_reconcile_pending(&self) {
        self.reconcile_pending.store(true, Ordering::Release);
    }

    /// Runs the startup reconciliation task and releases any waiters blocked on
    /// [`Self::mark_reconcile_pending`].
    pub(super) async fn finish_startup_reconcile(
        &self,
        signer: &CwasmSigningKey,
        now: u64,
    ) -> CwasmCacheScrubReport {
        let report = self.reconcile(signer, now).await;
        self.reconcile_pending.store(false, Ordering::Release);
        self.reconcile_done.notify_all();
        report
    }

    /// Points the cache at `namespace` (for example after `init` mounts a
    /// writable shared btrfs filesystem covering [`PERSISTENT_CWASM_CACHE_DIR`])
    /// and immediately scrubs unverifiable entries.
    pub(super) async fn attach_and_reconcile(
        &self,
        namespace: Namespace<StorageImpl>,
        signer: &CwasmSigningKey,
        now: u64,
    ) -> CwasmCacheScrubReport {
        let _guard = self.reconcile_lock.write().await;
        *self.namespace.lock() = namespace.clone();
        self.scrub_locked(&namespace, signer, now).await
    }

    /// Scrubs [`PERSISTENT_CWASM_CACHE_DIR`] in the currently active namespace.
    pub(super) async fn reconcile(
        &self,
        signer: &CwasmSigningKey,
        now: u64,
    ) -> CwasmCacheScrubReport {
        let _guard = self.reconcile_lock.write().await;
        let namespace = self.namespace.lock().clone();
        self.scrub_locked(&namespace, signer, now).await
    }

    /// Resets the cache's namespace back to `fallback` when `unmounted` is the
    /// tree that held the persistent mount being detached.
    pub(super) fn detach_if_namespace(
        &self,
        unmounted: &Namespace<StorageImpl>,
        fallback: Namespace<StorageImpl>,
    ) {
        let mut active = self.namespace.lock();
        if active.same_tree(unmounted) {
            *active = fallback;
        }
    }

    pub(super) fn stats(&self) -> CwasmCacheStats {
        self.counters.snapshot()
    }

    async fn wait_for_startup_reconcile(&self) {
        while self.reconcile_pending.load(Ordering::Acquire) {
            let notified = self.reconcile_done.notified();
            if !self.reconcile_pending.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }

    /// Looks up `key` on the persistent btrfs mount, verifying its `Written`
    /// provenance and Ed25519 signature against `signer` before returning the
    /// bare Wasmtime payload.
    ///
    /// If a stored file exists at the keyed path but fails verification, it is
    /// unlinked immediately and `None` is returned so the caller recompiles.
    pub(super) async fn lookup_verified(
        &self,
        key: &CwasmCacheKey,
        signer: &CwasmSigningKey,
        now: u64,
    ) -> Option<Bytes> {
        self.wait_for_startup_reconcile().await;
        let _guard = self.reconcile_lock.read().await;
        let namespace = self.namespace.lock().clone();
        let entry_absolute = key.absolute_path();
        let resolved = resolve_persistent_btrfs(&namespace, &entry_absolute)?;
        let entry_path = resolved.path();

        let metadata = match resolved.fs().stat(entry_path).await {
            Ok(metadata) => metadata,
            Err(FsError::NoEntry) => {
                self.counters.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            Err(error) => {
                tracing::warn!(
                    path = %entry_absolute,
                    ?error,
                    "failed to stat persistent cwasm cache entry"
                );
                self.counters.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };

        if metadata.kind != NodeKind::File {
            tracing::warn!(
                path = %entry_absolute,
                kind = ?metadata.kind,
                "persistent cwasm cache entry is not a regular file; removing it"
            );
            self.counters
                .invalid_on_read
                .fetch_add(1, Ordering::Relaxed);
            if metadata.kind == NodeKind::Symlink {
                unlink_and_sync(&namespace, &entry_absolute, now).await;
            }
            self.counters.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        let contents = match resolved.fs().read_whole(entry_path).await {
            Ok(contents) => contents,
            Err(FsError::NoEntry) => {
                self.counters.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            Err(error) => {
                tracing::warn!(
                    path = %entry_absolute,
                    ?error,
                    "failed to read persistent cwasm cache entry"
                );
                self.counters.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };

        match verify_cached_contents(contents, signer) {
            Ok(payload) => {
                self.counters.hits.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(
                    path = %entry_absolute,
                    payload_bytes = payload.len(),
                    "persistent cwasm cache hit"
                );
                Some(payload)
            }
            Err(reason) => {
                self.counters
                    .invalid_on_read
                    .fetch_add(1, Ordering::Relaxed);
                self.counters.misses.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    path = %entry_absolute,
                    reason,
                    "persistent cwasm cache entry failed verification; removing it"
                );
                unlink_and_sync(&namespace, &entry_absolute, now).await;
                None
            }
        }
    }

    /// Signs `payload` with `signer` and atomically writes `[payload || trailer]`
    /// to [`PERSISTENT_CWASM_CACHE_DIR`] when backed by a writable btrfs mount.
    ///
    /// Returns `true` when the entry was persisted and synced to disk.
    pub(super) async fn store_signed(
        &self,
        key: &CwasmCacheKey,
        payload: &[u8],
        signer: &CwasmSigningKey,
        now: u64,
    ) -> bool {
        self.wait_for_startup_reconcile().await;
        let _guard = self.reconcile_lock.read().await;
        let namespace = self.namespace.lock().clone();
        if !namespace_has_persistent_mount(&namespace) {
            return false;
        }
        let trailer = match cwasm::sign_artifact_trailer(payload, signer) {
            Ok(trailer) => trailer,
            Err(error) => {
                tracing::warn!(?error, "failed to sign cwasm artifact for persistent cache");
                return false;
            }
        };
        let seq = self.next_tmp_seq.fetch_add(1, Ordering::Relaxed);
        let tmp_absolute = format!("{}/{}", PERSISTENT_CWASM_CACHE_DIR, key.temp_file_name(seq));
        let final_absolute = key.absolute_path();
        match write_signed_cache_entry(
            &namespace,
            &tmp_absolute,
            &final_absolute,
            payload,
            &trailer,
            now,
        )
        .await
        {
            Ok(()) => {
                self.counters.stores.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(
                    path = %final_absolute,
                    payload_bytes = payload.len(),
                    trailer_bytes = trailer.len(),
                    "stored signed cwasm artifact in persistent cache"
                );
                true
            }
            Err(error) => {
                tracing::warn!(
                    path = %final_absolute,
                    ?error,
                    "failed to persist signed cwasm artifact"
                );
                // Best-effort removal of any staged temporary file left behind.
                let payer = StoragePayer::kernel();
                if let Ok(resolved) = namespace.resolve(&tmp_absolute)
                    && let Ok(writable) = resolved.writable()
                {
                    let _ = writable.unlink(resolved.path(), now, &payer).await;
                }
                false
            }
        }
    }

    async fn scrub_locked(
        &self,
        namespace: &Namespace<StorageImpl>,
        signer: &CwasmSigningKey,
        now: u64,
    ) -> CwasmCacheScrubReport {
        let Some(dir_resolved) = resolve_persistent_btrfs(namespace, PERSISTENT_CWASM_CACHE_DIR)
        else {
            return CwasmCacheScrubReport::default();
        };
        let dir_meta = match dir_resolved.fs().stat(dir_resolved.path()).await {
            Ok(meta) => meta,
            Err(FsError::NoEntry) => {
                self.counters.scrub_runs.fetch_add(1, Ordering::Relaxed);
                return CwasmCacheScrubReport::default();
            }
            Err(error) => {
                tracing::warn!(
                    dir = PERSISTENT_CWASM_CACHE_DIR,
                    ?error,
                    "failed to stat persistent cwasm cache directory during scrub"
                );
                return CwasmCacheScrubReport::default();
            }
        };
        if dir_meta.kind != NodeKind::Directory {
            tracing::warn!(
                dir = PERSISTENT_CWASM_CACHE_DIR,
                kind = ?dir_meta.kind,
                "persistent cwasm cache path is not a directory"
            );
            return CwasmCacheScrubReport::default();
        }
        drop(dir_resolved);

        let entries = match namespace.list(PERSISTENT_CWASM_CACHE_DIR).await {
            Ok(entries) => entries,
            Err(FsError::NoEntry) => {
                self.counters.scrub_runs.fetch_add(1, Ordering::Relaxed);
                return CwasmCacheScrubReport::default();
            }
            Err(error) => {
                tracing::warn!(
                    dir = PERSISTENT_CWASM_CACHE_DIR,
                    ?error,
                    "failed to list persistent cwasm cache directory during scrub"
                );
                return CwasmCacheScrubReport::default();
            }
        };

        let payer = StoragePayer::kernel();
        let mut report = CwasmCacheScrubReport::default();

        for entry in entries {
            let entry_absolute = format!("{PERSISTENT_CWASM_CACHE_DIR}/{}", entry.name);
            let Some(resolved) = resolve_persistent_btrfs(namespace, &entry_absolute) else {
                break;
            };
            match entry.kind {
                NodeKind::Directory => {
                    tracing::warn!(
                        path = %entry_absolute,
                        "unexpected directory inside persistent cwasm cache; leaving untouched"
                    );
                }
                NodeKind::Symlink => {
                    if let Ok(writable) = resolved.writable()
                        && writable.unlink(resolved.path(), now, &payer).await.is_ok()
                    {
                        report.removed += 1;
                    }
                }
                NodeKind::File => {
                    if is_temp_entry_name(&entry.name) {
                        if let Ok(writable) = resolved.writable()
                            && writable.unlink(resolved.path(), now, &payer).await.is_ok()
                        {
                            report.temp_removed += 1;
                        }
                        continue;
                    }
                    let valid = match resolved.fs().read_whole(resolved.path()).await {
                        Ok(contents) => verify_cached_contents(contents, signer).is_ok(),
                        Err(FsError::NoEntry) => continue,
                        Err(_) => false,
                    };
                    if valid {
                        report.kept += 1;
                    } else if let Ok(writable) = resolved.writable() {
                        match writable.unlink(resolved.path(), now, &payer).await {
                            Ok(()) | Err(FsError::NoEntry) => {
                                report.removed += 1;
                            }
                            Err(error) => {
                                tracing::warn!(
                                    path = %entry_absolute,
                                    ?error,
                                    "failed to remove unverifiable cwasm cache entry"
                                );
                            }
                        }
                    }
                }
                other => {
                    tracing::warn!(
                        path = %entry_absolute,
                        kind = ?other,
                        "unexpected non-file node inside persistent cwasm cache; leaving untouched"
                    );
                }
            }
        }

        if (report.removed > 0 || report.temp_removed > 0)
            && let Some(dir_resolved) =
                resolve_persistent_btrfs(namespace, PERSISTENT_CWASM_CACHE_DIR)
            && let Err(error) = dir_resolved.fs().sync(dir_resolved.path()).await
        {
            tracing::warn!(
                dir = PERSISTENT_CWASM_CACHE_DIR,
                ?error,
                "failed to sync persistent cwasm cache directory after scrub"
            );
        }

        self.counters.scrub_runs.fetch_add(1, Ordering::Relaxed);
        self.counters
            .scrub_kept
            .fetch_add(report.kept as u64, Ordering::Relaxed);
        self.counters
            .scrub_removed
            .fetch_add(report.removed as u64, Ordering::Relaxed);
        self.counters
            .scrub_temp_removed
            .fetch_add(report.temp_removed as u64, Ordering::Relaxed);

        tracing::info!(
            dir = PERSISTENT_CWASM_CACHE_DIR,
            kept = report.kept,
            removed = report.removed,
            temp_removed = report.temp_removed,
            signer = %signer.fingerprint(),
            "persistent cwasm cache reconciled"
        );
        report
    }
}

/// Verifies a cache file read back from storage.
///
/// Enforces all three trust invariants:
/// 1. The bytes carry [`FileContents::Written`] provenance (never trusted as
///    bootfs bytes).
/// 2. [`ProgramSource::from_file`] classifies them as
///    [`ProgramSource::SignedArtifact`].
/// 3. [`trusted_signed_payload`] verifies the Ed25519 signature trailer against
///    this boot's `signer` and returns a valid precompiled Wasmtime payload.
fn verify_cached_contents(
    contents: FileContents,
    signer: &CwasmSigningKey,
) -> Result<Bytes, &'static str> {
    if !matches!(contents, FileContents::Written(_)) {
        return Err("cached cwasm did not carry Written provenance");
    }
    let ProgramSource::SignedArtifact(bytes) = ProgramSource::from_file(contents) else {
        return Err("cached file did not carry a signed cwasm trailer");
    };
    let payload = trusted_signed_payload(bytes, signer)
        .map_err(|_| "cached cwasm failed signature verification")?;
    if WasmtimePrecompiledKind::detect(&payload).is_none() {
        return Err("verified cwasm payload is not a precompiled Wasmtime artifact");
    }
    Ok(payload)
}

fn namespace_has_persistent_mount<StorageImpl: crate::Storage>(
    namespace: &Namespace<StorageImpl>,
) -> bool {
    resolve_persistent_btrfs(namespace, PERSISTENT_CWASM_CACHE_DIR).is_some()
}

fn resolve_persistent_btrfs<'a, StorageImpl: crate::Storage>(
    namespace: &'a Namespace<StorageImpl>,
    absolute: &'a str,
) -> Option<crate::Resolved<'a, StorageImpl>> {
    let resolved = namespace.resolve(absolute).ok()?;
    if !resolved.grant().rights.contains(FileSystemRights::WRITE) {
        return None;
    }
    match resolved.fs() {
        MountedFs::Btrfs(btrfs) if btrfs.writable().is_some() => Some(resolved),
        _ => None,
    }
}

async fn unlink_and_sync<StorageImpl: crate::Storage>(
    namespace: &Namespace<StorageImpl>,
    entry_absolute: &str,
    now: u64,
) {
    let payer = StoragePayer::kernel();
    if let Some(resolved) = resolve_persistent_btrfs(namespace, entry_absolute)
        && let Ok(writable) = resolved.writable()
        && let Err(error) = writable.unlink(resolved.path(), now, &payer).await
        && error != FsError::NoEntry
    {
        tracing::warn!(
            path = entry_absolute,
            ?error,
            "failed to unlink invalid cwasm cache entry"
        );
        return;
    }
    if let Some(dir_resolved) = resolve_persistent_btrfs(namespace, PERSISTENT_CWASM_CACHE_DIR) {
        let _ = dir_resolved.fs().sync(dir_resolved.path()).await;
    }
}

/// Ensures [`PERSISTENT_CWASM_CACHE_DIR`] exists strictly inside the writable
/// btrfs mount that backs it.
async fn ensure_cache_directory<StorageImpl: crate::Storage>(
    namespace: &Namespace<StorageImpl>,
    now: u64,
    payer: &StoragePayer,
) -> FsResult<()> {
    let resolved =
        resolve_persistent_btrfs(namespace, PERSISTENT_CWASM_CACHE_DIR).ok_or(FsError::NoEntry)?;
    let relative = resolved.path().as_str();
    if !relative.is_empty() {
        let writable = resolved.writable()?;
        let ends = relative
            .match_indices('/')
            .map(|(end, _)| end)
            .chain(core::iter::once(relative.len()));
        for end in ends {
            let prefix = FsPath::new(&relative[..end]).ok_or(FsError::Invalid)?;
            match writable.create_directory(prefix, now, payer).await {
                Ok(()) | Err(FsError::Exists) => {}
                Err(error) => return Err(error),
            }
        }
    }
    let meta = resolved.fs().stat(resolved.path()).await?;
    if meta.kind != NodeKind::Directory {
        return Err(FsError::NotDirectory);
    }
    Ok(())
}

async fn write_signed_cache_entry<StorageImpl: crate::Storage>(
    namespace: &Namespace<StorageImpl>,
    tmp_absolute: &str,
    final_absolute: &str,
    payload: &[u8],
    trailer: &[u8],
    now: u64,
) -> FsResult<()> {
    let payer = StoragePayer::kernel();
    ensure_cache_directory(namespace, now, &payer).await?;
    let total_len = payload
        .len()
        .checked_add(trailer.len())
        .ok_or(FsError::Overflow)?;
    {
        let tmp_resolved =
            resolve_persistent_btrfs(namespace, tmp_absolute).ok_or(FsError::NoEntry)?;
        let writable = tmp_resolved.writable()?;
        let tmp_path = tmp_resolved.path();
        writable
            .open(
                tmp_path,
                OpenFlags::CREATE | OpenFlags::EXCLUSIVE,
                now,
                &payer,
            )
            .await?;
        let mut next = writable
            .prepare_write(tmp_path, WritePosition::At(0), total_len, now, &payer)
            .await?;
        loop {
            let filled = next.fill(|offset, dst| {
                copy_payload_and_trailer(offset, dst, 0, payload, payload.len(), trailer);
            });
            match filled.submit().await? {
                WriteProgress::Done(landed) => {
                    if landed.len != total_len {
                        return Err(FsError::NoSpace);
                    }
                    break;
                }
                WriteProgress::More(more) => {
                    next = more;
                }
            }
        }
    }
    namespace
        .rename(
            tmp_absolute,
            final_absolute,
            RenameMode::Replace,
            now,
            &payer,
        )
        .await?;
    if let Some(dir_resolved) = resolve_persistent_btrfs(namespace, PERSISTENT_CWASM_CACHE_DIR) {
        dir_resolved.fs().sync(dir_resolved.path()).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::vec;
    use alloc::vec::Vec;
    use core::num::NonZeroUsize;
    use std::io::{Read, Seek, SeekFrom};

    use ferrosys::btrfs::{FormatOptions, format_to};
    use ferrosys::{Metadata as BtrfsMetadata, Timestamp, TreeBuilder};
    use futures_lite::future::{block_on, zip};
    use helios_hal::cpu::{Cpu, ProcessorId};
    use helios_hal::fs::{FileSystem, FileSystemRights, OpenFlags};
    use helios_hal::measured_boot::{
        MeasuredBoot, MeasurementDigest, MeasurementRegister, MeasurementSet, NoMeasuredBoot,
    };
    use helios_hal::measured_boot_model::MeasuredBootModel;
    use helios_hal::numa::SingleNode;
    use helios_hal::{
        DeviceInventory, DmaModel, Platform, ProcessorStartupPolicy, ProcessorTopology,
    };

    use super::*;
    use crate::io::{MemoryDisk, cache_over};
    use crate::signing_key::{PAYLOAD_REGISTER, SeedSource, settle_signing_key};
    use crate::test_support::{
        TestCpu, TestNetworkService, UnsupportedHostFileSystem, floor_only_probe,
    };
    use crate::vfs::{BtrfsFs, BtrfsWriteOptions, CommitPolicy, MountGrant, MountSharing};
    use crate::wasmtime_adapter::component_host::service::{
        CompileAuthority, ProgramExecContext, UserProgramService, install_program_service,
        test_store,
    };
    use crate::{
        BlockCache, BootFs, BootPayload, DebugSerialWriter, EmbeddedBootDirectory, EmbeddedBootFs,
        GuestIsa, HostRuntimeState, MountTable, MountedFs, NoVsock, OomPolicy, ProcessAuthority,
        RootEntropy, RuntimeState, Storage,
    };

    #[derive(Clone, Copy)]
    struct DiskStorage;

    impl Storage for DiskStorage {
        type HostShare = UnsupportedHostFileSystem;
        type Disk = MemoryDisk;
    }

    const PCR4: MeasurementRegister = MeasurementRegister::new(4);
    const KERNEL_IMAGE_REGISTERS: MeasurementSet = MeasurementSet::of(&[PCR4, PAYLOAD_REGISTER]);
    const TEST_NOW: u64 = 1_700_000_000_000_000_000;

    fn empty_btrfs_image() -> Vec<u8> {
        let time = Timestamp::from_secs(1_700_000_000);
        // ferrosys' default geometry requires a volume above 109 MiB.
        let size = 128 << 20;
        let mut image = tempfile::tempfile().expect("image file");
        image.set_len(size).expect("image length");
        format_to(
            &mut image,
            TreeBuilder::new().root(BtrfsMetadata::new(0o755, time)),
            size,
            FormatOptions::new([0x59; 16], time),
        )
        .expect("formats btrfs");
        image.seek(SeekFrom::Start(0)).expect("rewinds");
        let mut bytes = Vec::new();
        image.read_to_end(&mut bytes).expect("reads image");
        bytes
    }

    /// Minimal valid Wasmtime precompiled component ELF header plus body bytes
    /// that satisfies [`WasmtimePrecompiledKind::detect`].
    fn synthetic_precompiled_component(tag: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0_u8; 64 + tag.len()];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2; // ELFCLASS64
        bytes[5] = 1; // little-endian
        bytes[6] = 1; // EV_CURRENT
        bytes[7] = 200; // ELFOSABI_WASMTIME
        bytes[16..18].copy_from_slice(&1_u16.to_le_bytes()); // ET_REL
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes()); // e_version
        bytes[48..52].copy_from_slice(&2_u32.to_le_bytes()); // EF_WASMTIME_COMPONENT
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes()); // e_ehsize
        bytes[58..60].copy_from_slice(&64_u16.to_le_bytes()); // e_shentsize
        bytes[64..].copy_from_slice(tag);
        bytes
    }

    /// Minimal valid raw WebAssembly core module bytes (`\0asm` version 1).
    fn sample_raw_wasm(custom_name: &str) -> Bytes {
        let mut module = wasm_encoder::Module::new();
        module.section(&wasm_encoder::CustomSection {
            name: alloc::borrow::Cow::Borrowed(custom_name),
            data: alloc::borrow::Cow::Borrowed(b"helios-579"),
        });
        Bytes::from(module.finish())
    }

    fn measured_boot_device() -> MeasuredBootModel {
        let mut tpm = MeasuredBootModel::new(KERNEL_IMAGE_REGISTERS);
        measure_bootloader_kernel(&mut tpm);
        tpm
    }

    fn measure_bootloader_kernel(tpm: &mut MeasuredBootModel) {
        // Simulate Limine measuring the kernel image before handing off to Helios.
        block_on(tpm.extend(PCR4, &[MeasurementDigest::Sha256([0x33; 32])]))
            .expect("extending PCR4 succeeds");
    }

    fn power_cycle_measured_boot(tpm: &mut MeasuredBootModel) {
        tpm.power_cycle();
        measure_bootloader_kernel(tpm);
    }

    fn btrfs_write_options(entropy: &triomphe::Arc<RootEntropy>) -> BtrfsWriteOptions {
        BtrfsWriteOptions {
            entropy: entropy.clone(),
            concurrency: NonZeroUsize::new(1).expect("non-zero"),
            compress: None,
            commit: Some(CommitPolicy::for_machine(64 << 20)),
            max_inline: None,
            now: TEST_NOW,
        }
    }

    fn boot_namespace_with_var() -> Namespace<DiskStorage> {
        const DIRS: &[EmbeddedBootDirectory] = &[
            EmbeddedBootDirectory::new("var", 0),
            EmbeddedBootDirectory::new("var/cache", 0),
            EmbeddedBootDirectory::new("var/cache/cwasm", 0),
        ];
        let boot = BootFs::new(EmbeddedBootFs::new(DIRS, &[]), crate::vfs::BOOT_DEVICE);
        Namespace::new(MountTable::new(boot, 1))
    }

    /// Test host backing simulated multi-boot cycles in one test process.
    ///
    /// Primes the process-global bootstrap allocator and `Kernel` once, then
    /// each [`Self::boot`] call creates a completely fresh `RuntimeState`,
    /// `RootEntropy`, settled signing key, `UserProgramService`, and VFS
    /// namespace over the persistent `MemoryDisk`.
    struct TestMachine {
        kernel: crate::Kernel<TestCpu, helios_hal::watchdog::NoWatchdog, NoMeasuredBoot>,
    }

    impl TestMachine {
        fn new() -> Self {
            #[derive(Default)]
            struct NullConsole;
            impl core::fmt::Write for NullConsole {
                fn write_str(&mut self, _: &str) -> core::fmt::Result {
                    Ok(())
                }
            }

            let backing: &'static mut [u8] =
                alloc::boxed::Box::leak(alloc::vec![0u8; 64 * 1024 * 1024].into_boxed_slice());
            // SAFETY: `backing` is a valid, exclusively owned, leaked `'static` mutable slice
            // obtained via `Box::leak` for this single-process test's bootstrap memory region.
            let region = unsafe {
                helios_hal::memory::MemoryRegion::new(
                    core::ptr::NonNull::from(backing),
                    helios_hal::numa::NodeId::FIRST,
                )
            };
            let bootstrap = ProcessorId::new(0);
            crate::test_processor_identity::set(bootstrap);
            let pool =
                crate::prime_bootstrap_allocator(core::iter::once(region), &SingleNode::new(1));
            let group = crate::ExecutorGroup::new(pool);
            let cpu = TestCpu::with_entropy(0x01);
            let platform = Platform::new(NullConsole, cpu)
                .with_topology(
                    ProcessorTopology::start_all_secondaries(bootstrap, 1)
                        .with_startup_policy(ProcessorStartupPolicy::BootstrapOnly),
                )
                .with_dma_model(DmaModel::Translated)
                .with_devices(DeviceInventory::new());
            let kernel = crate::init(platform, group);
            Self { kernel }
        }

        fn boot<M: MeasuredBoot>(
            &self,
            boot_entropy_seed: u8,
            measured_boot: Option<&mut M>,
            measured_payload: &[u8],
        ) -> BootHarness {
            let cpu = TestCpu::with_entropy(boot_entropy_seed);
            let state: HostRuntimeState<TestCpu, TestNetworkService, DiskStorage> =
                RuntimeState::new(
                    cpu.timebase(),
                    1,
                    0,
                    BootPayload::for_tests(),
                    GuestIsa::for_build_target(cpu.native_feature_probe()),
                );
            let generation = crate::MachineGeneration::new(None);
            state.install_machine_generation(generation.clone());
            state.install_root_entropy(crate::seed_root_entropy(
                &cpu,
                None,
                None::<&crate::NoEntropyDevice>,
                generation,
            ));

            let settled = block_on(settle_signing_key(
                measured_boot,
                measured_payload,
                state.root_entropy(),
            ))
            .expect("settling test signing key must succeed");
            let seed_source = settled.source;
            state.install_settled_signing_key(settled);

            let service = install_program_service(
                &self.kernel,
                &cpu,
                &state,
                |_, _| {},
                DebugSerialWriter::of::<test_store::DiscardPort>(),
            );

            BootHarness {
                cpu,
                timer: self.kernel.timer(),
                spawner: self.kernel.spawner(),
                state,
                service,
                seed_source,
            }
        }
    }

    struct BootHarness {
        cpu: TestCpu,
        timer: crate::Timer<TestCpu>,
        spawner: crate::Spawner<TestCpu>,
        state: HostRuntimeState<TestCpu, TestNetworkService, DiskStorage>,
        service: UserProgramService<TestCpu, TestNetworkService, DiskStorage>,
        seed_source: SeedSource,
    }

    impl BootHarness {
        fn exec_context(
            &self,
        ) -> ProgramExecContext<TestCpu, TestNetworkService, DiskStorage, NoVsock> {
            ProgramExecContext {
                cpu: self.cpu,
                timer: self.timer.clone(),
                spawner: self.spawner.clone(),
                runtime_state: self.state.clone(),
                instance_registry: self.state.instance_registry(),
                parent_instance_id: None,
                read_serial: |_, _| {},
                write_serial: DebugSerialWriter::of::<test_store::DiscardPort>(),
            }
        }
    }

    async fn mount_btrfs_at(
        namespace: &Namespace<DiskStorage>,
        disk: &MemoryDisk,
        point: &str,
        entropy: &triomphe::Arc<RootEntropy>,
        read_only: bool,
    ) -> (
        BlockCache<MemoryDisk>,
        BtrfsFs<MemoryDisk>,
        Option<crate::vfs::BtrfsService<MemoryDisk>>,
    ) {
        let cache = cache_over(disk, 64, 1);
        let (fs, service) = if read_only {
            let fs = BtrfsFs::mount(cache.disk(0), || namespace.table().allocate_device())
                .await
                .expect("mount read-only btrfs");
            (fs, None)
        } else {
            let (fs, service) = BtrfsFs::mount_writable_with_allocator(
                cache.disk(0),
                namespace.table().device_allocator(),
                btrfs_write_options(entropy),
            )
            .await
            .expect("mount writable btrfs");
            (fs, Some(service))
        };
        let rights = if read_only {
            FileSystemRights::READ
        } else {
            FileSystemRights::READ | FileSystemRights::WRITE
        };
        let authority = ProcessAuthority::root();
        let cap = authority.derive_mount_cap(point).expect("mount cap");
        namespace
            .mount(
                &cap,
                MountedFs::Btrfs(fs.clone()),
                MountGrant {
                    rights,
                    sharing: MountSharing::Shared,
                },
            )
            .await
            .expect("mount btrfs into namespace");
        (cache, fs, service)
    }

    /// Runs `body` concurrently beside a writable btrfs background service on
    /// the kernel's executor and cleanly unmounts the filesystem so all pending
    /// writes commit to `disk`.
    fn with_mounted_btrfs<R: 'static>(
        machine: &TestMachine,
        namespace: Namespace<DiskStorage>,
        disk: MemoryDisk,
        point: &'static str,
        entropy: triomphe::Arc<RootEntropy>,
        body: impl core::future::Future<Output = R> + 'static,
    ) -> R {
        let timer = machine.kernel.timer();
        machine.kernel.run_local_future(async move {
            let (_cache, fs, btrfs_service) =
                mount_btrfs_at(&namespace, &disk, point, &entropy, false).await;
            let btrfs_service = btrfs_service.expect("writable mount yields service");
            let client = async {
                let result = body.await;
                fs.unmount().await;
                result
            };
            let (result, ()) = zip(client, btrfs_service.run(timer)).await;
            result
        })
    }

    #[test]
    fn cache_key_changes_with_every_input_dimension() {
        let wasm_a = sample_raw_wasm("prog-a");
        let wasm_b = sample_raw_wasm("prog-b");
        let compiler_a: [u8; 32] = Sha256::digest(b"compiler-v1").into();
        let compiler_b: [u8; 32] = Sha256::digest(b"compiler-v2").into();
        let x86_v3 = CwasmTarget::new("x86_64-unknown-none", "x86-64-v3").unwrap();
        let x86_v4 = CwasmTarget::new("x86_64-unknown-none", "x86-64-v4").unwrap();
        let arm = CwasmTarget::new("aarch64-unknown-none", "aarch64-lse-fp16").unwrap();

        let base =
            CwasmCacheKey::compute(&wasm_a, &compiler_a, x86_v3, AotCompileHint::Performance);
        assert_eq!(
            base,
            CwasmCacheKey::compute(&wasm_a, &compiler_a, x86_v3, AotCompileHint::Performance)
        );
        assert_ne!(
            base,
            CwasmCacheKey::compute(&wasm_b, &compiler_a, x86_v3, AotCompileHint::Performance),
            "different wasm input must yield a different cache key"
        );
        assert_ne!(
            base,
            CwasmCacheKey::compute(&wasm_a, &compiler_b, x86_v3, AotCompileHint::Performance),
            "different compiler plugin identity must yield a different cache key"
        );
        assert_ne!(
            base,
            CwasmCacheKey::compute(&wasm_a, &compiler_a, x86_v4, AotCompileHint::Performance),
            "different ISA level flags must yield a different cache key"
        );
        assert_ne!(
            base,
            CwasmCacheKey::compute(&wasm_a, &compiler_a, arm, AotCompileHint::Performance),
            "different target triple must yield a different cache key"
        );
        assert_ne!(
            base,
            CwasmCacheKey::compute(&wasm_a, &compiler_a, x86_v3, AotCompileHint::Balanced),
            "different compile hint must yield a different cache key"
        );

        let file_name = base.file_name();
        assert_eq!(file_name.len(), 64 + CACHE_ENTRY_SUFFIX.len());
        assert!(file_name.ends_with(CACHE_ENTRY_SUFFIX));
        assert!(
            file_name[..64]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_eq!(
            base.absolute_path(),
            format!("{PERSISTENT_CWASM_CACHE_DIR}/{file_name}")
        );
    }

    /// Done-when #1: On a platform with confidential storage (sealed TPM seed),
    /// a second boot keeps the verified stored cwasm at startup and resolves
    /// the same raw-wasm program with zero compiler invocation and full
    /// `Written`-provenance signature verification.
    #[test]
    fn confidential_storage_second_boot_reuses_cached_cwasm_with_zero_compile() {
        let machine = TestMachine::new();
        let disk = MemoryDisk::holding_writable("cwasm-cache", &empty_btrfs_image());
        let mut tpm = measured_boot_device();
        let boot_payload = [0xAA; 32];
        let raw_wasm = sample_raw_wasm("hello-persist");
        let compiler_bytes = Bytes::from_static(b"compiler-plugin-binary-v1");
        let compiled_payload = Bytes::from(synthetic_precompiled_component(b"compiled-hello-v1"));

        // Boot 1: TPM provisions & seals the seed; compile result is signed and persisted.
        let boot1 = machine.boot(0x11, Some(&mut tpm), &boot_payload);
        assert!(matches!(boot1.seed_source, SeedSource::Provisioned(_)));
        let _compiler_handle_1 = boot1.service.install_compiler_provider(
            String::from("compiler"),
            String::from("/bin/compiler.cwasm"),
            compiler_bytes.clone(),
            OomPolicy::KernelPlugin,
            None,
        );
        let reg1 = boot1
            .service
            .compiler_provider_registration()
            .expect("compiler registered");
        let key = CwasmCacheKey::compute(
            &raw_wasm,
            &reg1.identity,
            boot1.service.guest_isa().compile_target(),
            AotCompileHint::Performance,
        );

        let boot1_ns = boot_namespace_with_var();
        let boot1_service = boot1.service.clone();
        let boot1_payload = compiled_payload.clone();
        with_mounted_btrfs(
            &machine,
            boot1_ns.clone(),
            disk.clone(),
            "/var",
            boot1.state.root_entropy_handle().clone(),
            async move {
                let scrub = boot1_service
                    .attach_and_reconcile_cwasm_cache(boot1_ns.clone(), TEST_NOW)
                    .await;
                assert_eq!(scrub, CwasmCacheScrubReport::default());

                // First lookup misses before anything is stored.
                assert!(
                    boot1_service
                        .lookup_cached_cwasm(&key, TEST_NOW)
                        .await
                        .is_none()
                );

                // Persist the signed compiler output.
                assert!(
                    boot1_service
                        .store_cached_cwasm(&key, &boot1_payload, TEST_NOW)
                        .await
                );

                // Read-back carries Written provenance (never Boot).
                let entry_path = key.absolute_path();
                let resolved = boot1_ns
                    .resolve(&entry_path)
                    .expect("cached entry resolves");
                let contents = resolved
                    .fs()
                    .read_whole(resolved.path())
                    .await
                    .expect("cached entry readable");
                assert!(matches!(contents, FileContents::Written(_)));
            },
        );
        let boot1_fingerprint = boot1.service.cwasm_signing_key_fingerprint();
        drop(boot1);

        // Boot 2: same TPM state & payload unseals the exact same signing key.
        power_cycle_measured_boot(&mut tpm);
        let boot2 = machine.boot(0x22, Some(&mut tpm), &boot_payload);
        assert_eq!(boot2.seed_source, SeedSource::Unsealed);
        assert_eq!(
            boot2.service.cwasm_signing_key_fingerprint(),
            boot1_fingerprint
        );
        let _compiler_handle_2 = boot2.service.install_compiler_provider(
            String::from("compiler"),
            String::from("/bin/compiler.cwasm"),
            compiler_bytes,
            OomPolicy::KernelPlugin,
            None,
        );
        let exec_auth = ProcessAuthority::root()
            .derive_exec_authority()
            .expect("root holds exec authority");
        let compile_auth = CompileAuthority::from(&exec_auth);
        let exec_context = boot2.exec_context();

        let boot2_ns = boot_namespace_with_var();
        let boot2_service = boot2.service.clone();
        with_mounted_btrfs(
            &machine,
            boot2_ns.clone(),
            disk.clone(),
            "/var",
            boot2.state.root_entropy_handle().clone(),
            async move {
                // Startup reconciliation verifies and keeps the stored cwasm.
                let scrub = boot2_service
                    .attach_and_reconcile_cwasm_cache(boot2_ns.clone(), TEST_NOW + 10)
                    .await;
                assert_eq!(
                    scrub,
                    CwasmCacheScrubReport {
                        kept: 1,
                        removed: 0,
                        temp_removed: 0,
                    }
                );

                // Running the same raw wasm hits the verified persistent cache
                // with zero compiler invocation!
                let resolved_payload = boot2_service
                    .resolve_raw_wasm_payload(
                        &compile_auth,
                        &exec_context,
                        &raw_wasm,
                        AotCompileHint::Performance,
                        DebugSerialWriter::of::<test_store::DiscardPort>(),
                    )
                    .await
                    .expect("second boot resolves raw wasm from persistent cache");
                assert_eq!(resolved_payload, compiled_payload);
                assert_eq!(boot2_service.compile_invocations(), 0);
                let stats = boot2_service.cwasm_cache_stats();
                assert_eq!(stats.hits, 1);
                assert_eq!(stats.misses, 0);
            },
        );
    }

    /// Done-when #2: On a platform without confidential storage (ephemeral key
    /// changes every boot), reboot removes the stored file at startup so it is
    /// already gone before any program runs, and the next run misses and must
    /// compile again.
    #[test]
    fn ephemeral_key_reboot_removes_stored_file_on_boot_and_recompiles() {
        let machine = TestMachine::new();
        let disk = MemoryDisk::holding_writable("cwasm-cache", &empty_btrfs_image());
        let raw_wasm = sample_raw_wasm("ephemeral-prog");
        let compiler_identity: [u8; 32] = Sha256::digest(b"compiler-plugin-v1").into();
        let compiled_payload = Bytes::from(synthetic_precompiled_component(b"ephemeral-output"));

        // Boot 1: no measured boot -> ephemeral key K1.
        let boot1 = machine.boot(0x31, None::<&mut NoMeasuredBoot>, &[0xBB; 32]);
        assert_eq!(boot1.seed_source, SeedSource::Ephemeral);
        let key = CwasmCacheKey::compute(
            &raw_wasm,
            &compiler_identity,
            boot1.service.guest_isa().compile_target(),
            AotCompileHint::Performance,
        );
        let boot1_ns = boot_namespace_with_var();
        let boot1_service = boot1.service.clone();
        with_mounted_btrfs(
            &machine,
            boot1_ns.clone(),
            disk.clone(),
            "/var",
            boot1.state.root_entropy_handle().clone(),
            async move {
                boot1_service
                    .attach_and_reconcile_cwasm_cache(boot1_ns.clone(), TEST_NOW)
                    .await;
                assert!(
                    boot1_service
                        .store_cached_cwasm(&key, &compiled_payload, TEST_NOW)
                        .await
                );
                let entries = boot1_ns
                    .list(PERSISTENT_CWASM_CACHE_DIR)
                    .await
                    .expect("cache dir exists");
                assert_eq!(entries.len(), 1);
            },
        );
        let k1_fp = boot1.service.cwasm_signing_key_fingerprint();
        drop(boot1);

        // Boot 2: no measured boot -> new ephemeral key K2 != K1.
        let boot2 = machine.boot(0x32, None::<&mut NoMeasuredBoot>, &[0xBB; 32]);
        assert_eq!(boot2.seed_source, SeedSource::Ephemeral);
        assert_ne!(boot2.service.cwasm_signing_key_fingerprint(), k1_fp);
        let boot2_ns = boot_namespace_with_var();
        let boot2_service = boot2.service.clone();
        let exec_context = boot2.exec_context();
        with_mounted_btrfs(
            &machine,
            boot2_ns.clone(),
            disk.clone(),
            "/var",
            boot2.state.root_entropy_handle().clone(),
            async move {
                let scrub = boot2_service
                    .attach_and_reconcile_cwasm_cache(boot2_ns.clone(), TEST_NOW + 10)
                    .await;
                assert_eq!(
                    scrub,
                    CwasmCacheScrubReport {
                        kept: 0,
                        removed: 1,
                        temp_removed: 0,
                    }
                );

                // The stored file is ALREADY gone right after boot, before running anything.
                let entries = boot2_ns
                    .list(PERSISTENT_CWASM_CACHE_DIR)
                    .await
                    .expect("cache dir remains");
                assert!(
                    entries.is_empty(),
                    "ephemeral reboot must scrub previous boot's cwasm immediately"
                );
                assert!(
                    boot2_service
                        .lookup_cached_cwasm(&key, TEST_NOW + 11)
                        .await
                        .is_none(),
                    "lookup after ephemeral reboot must miss so the program recompiles"
                );

                // Calling `resolve_raw_wasm_payload` misses the cache and enters
                // the compiler invocation path (incrementing `compile_invocations`).
                let _compiler_handle = boot2_service.install_compiler_provider(
                    String::from("compiler"),
                    String::from("/bin/compiler.cwasm"),
                    Bytes::from_static(b"compiler-plugin-v1"),
                    OomPolicy::KernelPlugin,
                    None,
                );
                let exec_auth = ProcessAuthority::root()
                    .derive_exec_authority()
                    .expect("root holds exec authority");
                let compile_auth = CompileAuthority::from(&exec_auth);
                assert_eq!(boot2_service.compile_invocations(), 0);
                let _ = boot2_service
                    .resolve_raw_wasm_payload(
                        &compile_auth,
                        &exec_context,
                        &raw_wasm,
                        AotCompileHint::Performance,
                        DebugSerialWriter::of::<test_store::DiscardPort>(),
                    )
                    .await;
                assert_eq!(
                    boot2_service.compile_invocations(),
                    1,
                    "ephemeral reboot must invoke the compiler plugin again"
                );
            },
        );

        // Boot 3 (verify deletion was durably committed to disk on Boot 2):
        let boot3 = machine.boot(0x33, None::<&mut NoMeasuredBoot>, &[0xBB; 32]);
        let boot3_ns = boot_namespace_with_var();
        with_mounted_btrfs(
            &machine,
            boot3_ns.clone(),
            disk,
            "/var",
            boot3.state.root_entropy_handle().clone(),
            async move {
                let entries = boot3_ns
                    .list(PERSISTENT_CWASM_CACHE_DIR)
                    .await
                    .expect("cache dir readable");
                assert!(entries.is_empty(), "scrub deletion must persist on disk");
            },
        );
    }

    /// Done-when #3: A stored cwasm whose signature fails (corrupted signature
    /// or payload, build-root-signed artifact, or leftover temp file) is
    /// removed at boot while valid entries under the same key remain usable.
    #[test]
    fn corrupted_signature_stored_cwasm_is_removed_at_boot_while_valid_stays() {
        let machine = TestMachine::new();
        let disk = MemoryDisk::holding_writable("cwasm-cache", &empty_btrfs_image());
        let mut tpm = measured_boot_device();
        let boot_payload = [0xCC; 32];
        let compiler_identity: [u8; 32] = Sha256::digest(b"compiler-plugin-v1").into();
        let wasm_good = sample_raw_wasm("good");
        let wasm_tampered = sample_raw_wasm("tampered");
        let payload_good = Bytes::from(synthetic_precompiled_component(b"good-payload"));
        let payload_tampered = Bytes::from(synthetic_precompiled_component(b"tampered-payload"));

        // Boot 1: store both entries, then tamper with one, plus plant a
        // build-root-signed cwasm and a leftover staging temp file.
        let boot1 = machine.boot(0x41, Some(&mut tpm), &boot_payload);
        let key_good = CwasmCacheKey::compute(
            &wasm_good,
            &compiler_identity,
            boot1.service.guest_isa().compile_target(),
            AotCompileHint::Performance,
        );
        let key_tampered = CwasmCacheKey::compute(
            &wasm_tampered,
            &compiler_identity,
            boot1.service.guest_isa().compile_target(),
            AotCompileHint::Performance,
        );
        let boot1_ns = boot_namespace_with_var();
        let boot1_service = boot1.service.clone();
        let payload_good_1 = payload_good.clone();
        with_mounted_btrfs(
            &machine,
            boot1_ns.clone(),
            disk.clone(),
            "/var",
            boot1.state.root_entropy_handle().clone(),
            async move {
                boot1_service
                    .attach_and_reconcile_cwasm_cache(boot1_ns.clone(), TEST_NOW)
                    .await;
                assert!(
                    boot1_service
                        .store_cached_cwasm(&key_good, &payload_good_1, TEST_NOW)
                        .await
                );
                assert!(
                    boot1_service
                        .store_cached_cwasm(&key_tampered, &payload_tampered, TEST_NOW)
                        .await
                );

                // Corrupt one byte of `key_tampered`'s signature trailer on disk.
                let tampered_path = key_tampered.absolute_path();
                let resolved = boot1_ns.resolve(&tampered_path).expect("resolves");
                let FileContents::Written(orig) = resolved
                    .fs()
                    .read_whole(resolved.path())
                    .await
                    .expect("readable")
                else {
                    panic!("expected Written provenance");
                };
                let mut corrupted = orig.to_vec();
                let sig_byte = corrupted.len() - 13;
                corrupted[sig_byte] ^= 0xFF;
                let payer = StoragePayer::for_test();
                let writable = resolved.writable().expect("writable");
                let mut next = writable
                    .prepare_write(
                        resolved.path(),
                        WritePosition::At(0),
                        corrupted.len(),
                        TEST_NOW + 1,
                        &payer,
                    )
                    .await
                    .expect("prepare overwrite");
                loop {
                    let filled = next.fill(|off, dst| {
                        dst.copy_from_slice(&corrupted[off..off + dst.len()]);
                    });
                    match filled.submit().await.expect("submit overwrite") {
                        WriteProgress::Done(_) => break,
                        WriteProgress::More(more) => next = more,
                    }
                }

                // Also plant a build-root-signed cwasm (must be refused & removed)
                // and a leftover `.tmp.` staging file.
                let root_signed = cwasm::sign_artifact_with_build_root_for_tests(&payload_good_1);
                for (name, bytes) in [
                    ("root-signed.cwasm", root_signed.as_slice()),
                    (".abandoned.tmp.7", b"partial-bytes".as_slice()),
                ] {
                    let path = format!("{PERSISTENT_CWASM_CACHE_DIR}/{name}");
                    let r = boot1_ns.resolve(&path).expect("resolves");
                    let w = r.writable().expect("writable");
                    w.open(
                        r.path(),
                        OpenFlags::CREATE | OpenFlags::EXCLUSIVE,
                        TEST_NOW + 2,
                        &payer,
                    )
                    .await
                    .expect("create");
                    let mut next = w
                        .prepare_write(
                            r.path(),
                            WritePosition::At(0),
                            bytes.len(),
                            TEST_NOW + 2,
                            &payer,
                        )
                        .await
                        .expect("prepare");
                    loop {
                        let filled = next.fill(|off, dst| {
                            dst.copy_from_slice(&bytes[off..off + dst.len()]);
                        });
                        match filled.submit().await.expect("submit") {
                            WriteProgress::Done(_) => break,
                            WriteProgress::More(more) => next = more,
                        }
                    }
                }
            },
        );
        drop(boot1);

        // Boot 2: same TPM key unseals; startup scrub removes tampered,
        // build-root-signed, and temp files while keeping the valid entry.
        power_cycle_measured_boot(&mut tpm);
        let boot2 = machine.boot(0x42, Some(&mut tpm), &boot_payload);
        assert_eq!(boot2.seed_source, SeedSource::Unsealed);
        let boot2_ns = boot_namespace_with_var();
        let boot2_service = boot2.service.clone();
        with_mounted_btrfs(
            &machine,
            boot2_ns.clone(),
            disk,
            "/var",
            boot2.state.root_entropy_handle().clone(),
            async move {
                let scrub = boot2_service
                    .attach_and_reconcile_cwasm_cache(boot2_ns.clone(), TEST_NOW + 20)
                    .await;
                assert_eq!(
                    scrub,
                    CwasmCacheScrubReport {
                        kept: 1,
                        removed: 2,
                        temp_removed: 1,
                    }
                );

                // Only the valid entry remains on disk.
                let entries = boot2_ns
                    .list(PERSISTENT_CWASM_CACHE_DIR)
                    .await
                    .expect("cache dir readable");
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].name, key_good.file_name());

                // Valid entry verifies and hits; tampered entry is gone and misses.
                assert_eq!(
                    boot2_service
                        .lookup_cached_cwasm(&key_good, TEST_NOW + 21)
                        .await,
                    Some(payload_good)
                );
                assert!(
                    boot2_service
                        .lookup_cached_cwasm(&key_tampered, TEST_NOW + 21)
                        .await
                        .is_none()
                );
            },
        );
    }

    /// On a platform with confidential storage, when the measured boot payload
    /// changes so the old sealed key cannot be unsealed (`StateChanged`), the
    /// resealed boot scrubs every entry signed under the old key at startup.
    #[test]
    fn resealed_tpm_key_scrubs_previous_boot_entries_at_startup() {
        let machine = TestMachine::new();
        let disk = MemoryDisk::holding_writable("cwasm-cache", &empty_btrfs_image());
        let mut tpm = measured_boot_device();
        let raw_wasm = sample_raw_wasm("resealed-prog");
        let compiler_identity: [u8; 32] = Sha256::digest(b"compiler-plugin-v1").into();
        let payload = Bytes::from(synthetic_precompiled_component(b"resealed-payload"));

        let boot1 = machine.boot(0x51, Some(&mut tpm), &[0x01; 32]);
        let key = CwasmCacheKey::compute(
            &raw_wasm,
            &compiler_identity,
            boot1.service.guest_isa().compile_target(),
            AotCompileHint::Performance,
        );
        let boot1_ns = boot_namespace_with_var();
        let boot1_service = boot1.service.clone();
        with_mounted_btrfs(
            &machine,
            boot1_ns.clone(),
            disk.clone(),
            "/var",
            boot1.state.root_entropy_handle().clone(),
            async move {
                boot1_service
                    .attach_and_reconcile_cwasm_cache(boot1_ns.clone(), TEST_NOW)
                    .await;
                assert!(
                    boot1_service
                        .store_cached_cwasm(&key, &payload, TEST_NOW)
                        .await
                );
            },
        );
        drop(boot1);

        // Boot 2 with a different boot payload forces TPM reseal to a new key.
        power_cycle_measured_boot(&mut tpm);
        let boot2 = machine.boot(0x52, Some(&mut tpm), &[0x02; 32]);
        assert_eq!(
            boot2.seed_source,
            SeedSource::Provisioned(crate::ProvisionCause::StateChanged)
        );
        let boot2_ns = boot_namespace_with_var();
        let boot2_service = boot2.service.clone();
        with_mounted_btrfs(
            &machine,
            boot2_ns.clone(),
            disk,
            "/var",
            boot2.state.root_entropy_handle().clone(),
            async move {
                let scrub = boot2_service
                    .attach_and_reconcile_cwasm_cache(boot2_ns.clone(), TEST_NOW + 30)
                    .await;
                assert_eq!(
                    scrub,
                    CwasmCacheScrubReport {
                        kept: 0,
                        removed: 1,
                        temp_removed: 0,
                    }
                );
                let entries = boot2_ns
                    .list(PERSISTENT_CWASM_CACHE_DIR)
                    .await
                    .expect("cache dir readable");
                assert!(entries.is_empty());
            },
        );
    }

    /// Without a writable btrfs mount covering `/var/cache/cwasm` (only the
    /// volatile root MemoryFs or a read-only btrfs mount), the persistent cache
    /// stays inactive and writes nothing into volatile memory.
    #[test]
    fn volatile_or_readonly_mounts_are_not_used_as_persistent_cache() {
        let machine = TestMachine::new();
        let boot = machine.boot(0x61, None::<&mut NoMeasuredBoot>, &[0xDD; 32]);
        let key = CwasmCacheKey::compute(
            &sample_raw_wasm("volatile"),
            &[0x11; 32],
            GuestIsa::for_build_target(Some(floor_only_probe)).compile_target(),
            AotCompileHint::Performance,
        );
        let payload = Bytes::from(synthetic_precompiled_component(b"volatile-payload"));

        // Volatile RootFs only: store returns false and writes nothing.
        block_on(async {
            assert!(
                !boot
                    .service
                    .store_cached_cwasm(&key, &payload, TEST_NOW)
                    .await
            );
            assert!(
                boot.service
                    .lookup_cached_cwasm(&key, TEST_NOW)
                    .await
                    .is_none()
            );
        });

        // Read-only btrfs mount: also refused as writable cache target.
        let ro_disk = MemoryDisk::holding("cwasm-ro", &empty_btrfs_image(), false);
        let ns = boot_namespace_with_var();
        block_on(async {
            let (_cache, _fs, _svc) = mount_btrfs_at(
                &ns,
                &ro_disk,
                "/var",
                boot.state.root_entropy_handle(),
                true,
            )
            .await;
            let scrub = boot
                .service
                .attach_and_reconcile_cwasm_cache(ns.clone(), TEST_NOW)
                .await;
            assert_eq!(scrub, CwasmCacheScrubReport::default());
            assert!(
                !boot
                    .service
                    .store_cached_cwasm(&key, &payload, TEST_NOW)
                    .await
            );
        });
    }

    /// Mounting btrfs directly at `/var/cache/cwasm` works (mount root path is
    /// empty) and unmounting succeeds cleanly because the cache holds no
    /// long-lived mount hold.
    #[test]
    fn direct_mount_at_cache_dir_stores_verifies_and_unmounts_cleanly() {
        let machine = TestMachine::new();
        let disk = MemoryDisk::holding_writable("cwasm-direct", &empty_btrfs_image());
        let boot = machine.boot(0x71, None::<&mut NoMeasuredBoot>, &[0xEE; 32]);
        let key = CwasmCacheKey::compute(
            &sample_raw_wasm("direct"),
            &[0x22; 32],
            boot.service.guest_isa().compile_target(),
            AotCompileHint::Balanced,
        );
        let payload = Bytes::from(synthetic_precompiled_component(b"direct-payload"));
        let ns = boot_namespace_with_var();
        let timer = boot.timer.clone();

        block_on(async {
            let (_cache, _fs, btrfs_service) = mount_btrfs_at(
                &ns,
                &disk,
                PERSISTENT_CWASM_CACHE_DIR,
                boot.state.root_entropy_handle(),
                false,
            )
            .await;
            let btrfs_service = btrfs_service.expect("writable mount");
            let client = async {
                boot.service
                    .attach_and_reconcile_cwasm_cache(ns.clone(), TEST_NOW)
                    .await;
                assert!(
                    boot.service
                        .store_cached_cwasm(&key, &payload, TEST_NOW)
                        .await
                );
                assert_eq!(
                    boot.service.lookup_cached_cwasm(&key, TEST_NOW).await,
                    Some(payload.clone())
                );
                // Unmounting must not fail with MountError::Busy.
                let cap = ProcessAuthority::root()
                    .derive_unmount_cap(PERSISTENT_CWASM_CACHE_DIR)
                    .expect("unmount cap");
                ns.unmount(&cap)
                    .await
                    .expect("unmounting cache mount must succeed cleanly");
                boot.service
                    .detach_cwasm_cache(&ns, boot.state.root_namespace().clone());
            };
            zip(client, btrfs_service.run(timer)).await;
        });
    }

    /// Even if a cache file is corrupted after startup scrub, `lookup_verified`
    /// refuses to execute it, unlinks the corrupted entry, and reports a miss.
    #[test]
    fn mid_boot_corruption_is_refused_and_removed_on_lookup() {
        let machine = TestMachine::new();
        let disk = MemoryDisk::holding_writable("cwasm-mid", &empty_btrfs_image());
        let boot = machine.boot(0x81, None::<&mut NoMeasuredBoot>, &[0xFF; 32]);
        let key = CwasmCacheKey::compute(
            &sample_raw_wasm("mid-corrupt"),
            &[0x33; 32],
            boot.service.guest_isa().compile_target(),
            AotCompileHint::Performance,
        );
        let payload = Bytes::from(synthetic_precompiled_component(b"mid-payload"));
        let ns = boot_namespace_with_var();
        let boot_service = boot.service.clone();

        with_mounted_btrfs(
            &machine,
            ns.clone(),
            disk,
            "/var",
            boot.state.root_entropy_handle().clone(),
            async move {
                boot_service
                    .attach_and_reconcile_cwasm_cache(ns.clone(), TEST_NOW)
                    .await;
                assert!(
                    boot_service
                        .store_cached_cwasm(&key, &payload, TEST_NOW)
                        .await
                );

                // Corrupt payload byte 64 after scrub has already run.
                let path = key.absolute_path();
                let resolved = ns.resolve(&path).expect("resolves");
                let FileContents::Written(orig) = resolved
                    .fs()
                    .read_whole(resolved.path())
                    .await
                    .expect("readable")
                else {
                    panic!("expected Written");
                };
                let mut mutated = orig.to_vec();
                mutated[64] ^= 0x55;
                let payer = StoragePayer::for_test();
                let writable = resolved.writable().expect("writable");
                let mut next = writable
                    .prepare_write(
                        resolved.path(),
                        WritePosition::At(0),
                        mutated.len(),
                        TEST_NOW + 5,
                        &payer,
                    )
                    .await
                    .expect("prepare");
                loop {
                    let filled = next.fill(|off, dst| {
                        dst.copy_from_slice(&mutated[off..off + dst.len()]);
                    });
                    match filled.submit().await.expect("submit") {
                        WriteProgress::Done(_) => break,
                        WriteProgress::More(more) => next = more,
                    }
                }
                drop(resolved);

                assert!(
                    boot_service
                        .lookup_cached_cwasm(&key, TEST_NOW + 6)
                        .await
                        .is_none()
                );
                assert_eq!(boot_service.cwasm_cache_stats().invalid_on_read, 1);
                assert!(
                    ns.list(PERSISTENT_CWASM_CACHE_DIR)
                        .await
                        .expect("list")
                        .is_empty(),
                    "lookup must unlink corrupted entry"
                );
            },
        );
    }

    /// Replacing the compiler plugin binary changes its SHA-256 identity so
    /// cached artifacts compiled by the previous plugin are never reused.
    #[test]
    fn replacing_compiler_plugin_invalidates_cached_lookup() {
        let machine = TestMachine::new();
        let disk = MemoryDisk::holding_writable("cwasm-plugin-id", &empty_btrfs_image());
        let mut tpm = measured_boot_device();
        let boot_payload = [0xAB; 32];
        let raw_wasm = sample_raw_wasm("plugin-upgrade");
        let compiled_payload = Bytes::from(synthetic_precompiled_component(b"v1-output"));

        let boot1 = machine.boot(0x91, Some(&mut tpm), &boot_payload);
        let _v1 = boot1.service.install_compiler_provider(
            String::from("compiler"),
            String::from("/bin/compiler.cwasm"),
            Bytes::from_static(b"compiler-v1"),
            OomPolicy::KernelPlugin,
            None,
        );
        let key_v1 = CwasmCacheKey::compute(
            &raw_wasm,
            &boot1
                .service
                .compiler_provider_registration()
                .expect("v1 registered")
                .identity,
            boot1.service.guest_isa().compile_target(),
            AotCompileHint::Performance,
        );
        let ns = boot_namespace_with_var();
        let boot1_service = boot1.service.clone();
        let exec_context = boot1.exec_context();
        with_mounted_btrfs(
            &machine,
            ns.clone(),
            disk,
            "/var",
            boot1.state.root_entropy_handle().clone(),
            async move {
                boot1_service
                    .attach_and_reconcile_cwasm_cache(ns.clone(), TEST_NOW)
                    .await;
                assert!(
                    boot1_service
                        .store_cached_cwasm(&key_v1, &compiled_payload, TEST_NOW)
                        .await
                );

                // Upgrade the compiler plugin to a different binary on the same key.
                let _v2 = boot1_service.install_compiler_provider(
                    String::from("compiler"),
                    String::from("/bin/compiler.cwasm"),
                    Bytes::from_static(b"compiler-v2"),
                    OomPolicy::KernelPlugin,
                    None,
                );
                let exec_auth = ProcessAuthority::root()
                    .derive_exec_authority()
                    .expect("root holds exec authority");
                let compile_auth = CompileAuthority::from(&exec_auth);
                assert_eq!(boot1_service.compile_invocations(), 0);
                let _ = boot1_service
                    .resolve_raw_wasm_payload(
                        &compile_auth,
                        &exec_context,
                        &raw_wasm,
                        AotCompileHint::Performance,
                        DebugSerialWriter::of::<test_store::DiscardPort>(),
                    )
                    .await;
                assert_eq!(
                    boot1_service.compile_invocations(),
                    1,
                    "different compiler plugin identity must miss cache and invoke compiler"
                );
                assert_eq!(boot1_service.cwasm_cache_stats().hits, 0);
                assert_eq!(boot1_service.cwasm_cache_stats().misses, 1);
            },
        );
    }

    /// Symlinks placed inside `/var/cache/cwasm` are never followed and are
    /// removed during startup reconciliation.
    #[test]
    fn symlinks_in_cache_directory_are_removed_during_scrub() {
        let machine = TestMachine::new();
        let disk = MemoryDisk::holding_writable("cwasm-symlink", &empty_btrfs_image());
        let boot = machine.boot(0xA1, None::<&mut NoMeasuredBoot>, &[0xAC; 32]);
        let key = CwasmCacheKey::compute(
            &sample_raw_wasm("symlink-target"),
            &[0x44; 32],
            boot.service.guest_isa().compile_target(),
            AotCompileHint::Performance,
        );
        let ns = boot_namespace_with_var();
        let boot_service = boot.service.clone();
        with_mounted_btrfs(
            &machine,
            ns.clone(),
            disk,
            "/var",
            boot.state.root_entropy_handle().clone(),
            async move {
                let payer = StoragePayer::for_test();
                ensure_cache_directory(&ns, TEST_NOW, &payer)
                    .await
                    .expect("create cache dir");
                let link_abs = key.absolute_path();
                let resolved = ns.resolve(&link_abs).expect("resolves");
                resolved
                    .writable()
                    .expect("writable")
                    .symlink("escape-target", resolved.path(), TEST_NOW, &payer)
                    .await
                    .expect("create symlink");
                drop(resolved);

                let scrub = boot_service
                    .attach_and_reconcile_cwasm_cache(ns.clone(), TEST_NOW + 1)
                    .await;
                assert_eq!(
                    scrub,
                    CwasmCacheScrubReport {
                        kept: 0,
                        removed: 1,
                        temp_removed: 0,
                    }
                );
                assert!(
                    ns.list(PERSISTENT_CWASM_CACHE_DIR)
                        .await
                        .expect("list")
                        .is_empty()
                );
            },
        );
    }
}
