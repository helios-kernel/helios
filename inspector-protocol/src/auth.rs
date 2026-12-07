//! Unified Ed25519 + `postcard` authentication, short-lived `CapabilityCert`
//! issuance and offline monotonic attenuation, and `MachineIdentity` handshake
//! verification across `tcp+tls`, `vsock`, and `serial` inspector transports.
//!
//! Zero X.509 client-certificate parsing is performed anywhere in this protocol:
//! clients authenticate exclusively via raw 32-byte Ed25519 public keys (either
//! authorized static keys or Authority CA-signed short-lived [`CapabilityCert`]s
//! with optional offline [`AttenuationLink`] chains), bound to the node's live
//! `MachineIdentity` public key and, on `tcp+tls`, the RFC 8446 `tls-exporter`
//! channel binding.

use std::io;
use std::pin::Pin;
use std::sync::Arc;

use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use futures_io::{AsyncRead, AsyncWrite};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256, Sha512};
use thiserror::Error;

/// Default TCP port for `helios://` (`tcp+tls`) inspector endpoints.
pub const DEFAULT_INSPECTOR_TCP_PORT: u16 = 9443;

/// Bootfs/VFS path where `inspector-host` loads its serialized [`AuthPolicy`].
pub const INSPECTOR_POLICY_PATH: &str = "/etc/inspector/policy.postcard";

/// Bootfs/VFS path where authorized operator accounts ([`AccountPolicy`]) are
/// staged for on-screen console login and remote account authentication.
pub const HELIOS_ACCOUNTS_POLICY_PATH: &str = "/etc/helios/accounts.postcard";

/// Bootfs/VFS marker path staged by `--console-shell` to boot VT2 directly into
/// a non-interactive shell session (used by CI desktop smoke tests).
pub const CONSOLE_SHELL_FLAG_PATH: &str = "/etc/helios/console-shell";

/// Shared runtime VFS path (`/run` tmpfs) where the host GUI biometric broker
/// writes a signed [`ConsoleLoginAuthReply`] for `/console-session`.
pub const CONSOLE_AUTH_REPLY_PATH: &str = "/run/console-auth/reply.postcard";

/// Host-only filename (mode `0600`) holding the dev/test Ed25519 client seed
/// paired with the public key written into [`INSPECTOR_POLICY_PATH`] by
/// `helios-cli kernel-prebuild` / `image-build`.
pub const INSPECTOR_CLIENT_KEY_FILE: &str = "inspector-client-secret.key";

/// Domain label passed to `helios:system/machine-identity.sign` when signing
/// the inspector handshake challenge.
pub const MACHINE_IDENTITY_HANDSHAKE_DOMAIN: &str = "inspector-handshake";

/// Domain-separation prefix for on-screen guest terminal login challenges.
pub const CONSOLE_LOGIN_DOMAIN: &[u8] = b"helios.console.login.v1\0";

/// OpenSSH `SSHSIG` namespace used when signing Helios authentication
/// challenges with FIDO2 `-sk` keys via `ssh-keygen -Y sign`.
pub const FIDO2_SSHSIG_NAMESPACE: &str = "helios.auth";

/// Default FIDO2 relying-party application string for Helios operator keys.
pub const DEFAULT_FIDO2_APPLICATION: &str = "ssh:helios";

/// CTAP2 / FIDO2 authenticator data flag bit 0: User Presence (physical touch).
/// Defined in WebAuthn / CTAP2 authenticator data specification (bit 0 = 0x01).
pub const FIDO2_FLAG_UP: u8 = 0x01;

/// CTAP2 / FIDO2 authenticator data flag bit 2: User Verification (PIN / biometric).
/// Defined in WebAuthn / CTAP2 authenticator data specification (bit 2 = 0x04).
pub const FIDO2_FLAG_UV: u8 = 0x04;

/// RFC 8446 `tls-exporter` label used to derive the 32-byte channel binding on
/// `tcp+tls` inspector connections.
pub const TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-helios-inspector-v1";

/// Console-safe 8-byte frame sync magic for pre-RPC auth handshake messages.
///
/// Distinct from [`crate::wire::FRAME_MAGIC`] (`HRPC`) so interleaved guest
/// boot console lines on `serial` are skipped cleanly without colliding with
/// post-handshake WIT-RPC framing.
pub const AUTH_FRAME_MAGIC: [u8; 8] = [0xff, 0x00, b'H', b'A', b'U', b'T', 0xaa, 0x55];

/// Maximum encoded size of a single handshake or control message (64 KiB).
pub const MAX_AUTH_FRAME_SIZE: usize = 64 * 1024;

/// Current inspector authentication protocol version.
pub const AUTH_PROTOCOL_VERSION: u16 = 1;

/// Maximum offline attenuation links allowed on one [`CapabilityCert`].
pub const MAX_ATTENUATION_CHAIN_DEPTH: usize = 16;

/// Exact domain-separation prefix enforced by `helios:system/machine-identity.sign`
/// (`wit/deps/helios-system/machine-identity.wit`).
const MACHINE_IDENTITY_PREFIX: &[u8] = b"helios.machine-identity.v1\0";
const CAPABILITY_CERT_DOMAIN: &[u8] = b"helios.inspector.capability-cert.v1\0";
const ATTENUATION_LINK_DOMAIN: &[u8] = b"helios.inspector.attenuation.v1\0";
const CLIENT_AUTH_PROOF_DOMAIN: &[u8] = b"helios.inspector.client-auth.v1\0";
const HANDSHAKE_CHALLENGE_DOMAIN: &[u8] = b"helios.inspector.handshake-challenge.v1\0";
const MAX_SERIAL_PREAMBLE_BYTES: usize = 256 * 1024;

/// Transport carrying an inspector session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransportKind {
    TcpTls,
    Vsock,
    Serial,
}

impl TransportKind {
    #[must_use]
    pub const fn as_mask(self) -> TransportMask {
        match self {
            Self::TcpTls => TransportMask::TCP_TLS,
            Self::Vsock => TransportMask::VSOCK,
            Self::Serial => TransportMask::SERIAL,
        }
    }

    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::TcpTls => 1,
            Self::Vsock => 2,
            Self::Serial => 3,
        }
    }
}

macro_rules! define_mask {
    (
        $(#[$meta:meta])*
        pub struct $name:ident(u8, all = $all_val:expr) {
            $(pub const $bit_name:ident = $bit_val:expr;)*
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub struct $name(u8);

        impl $name {
            pub const EMPTY: Self = Self(0);
            $(pub const $bit_name: Self = Self($bit_val);)*
            pub const ALL: Self = Self($all_val);

            #[must_use]
            pub const fn from_bits_truncate(bits: u8) -> Self {
                Self(bits & $all_val)
            }

            #[must_use]
            pub const fn bits(self) -> u8 {
                self.0
            }

            #[must_use]
            pub const fn is_empty(self) -> bool {
                self.0 == 0
            }

            #[must_use]
            pub const fn contains(self, other: Self) -> bool {
                (self.0 & other.0) == other.0
            }

            #[must_use]
            pub const fn is_subset_of(self, ceiling: Self) -> bool {
                (self.0 & !ceiling.0) == 0
            }

            #[must_use]
            pub const fn union(self, other: Self) -> Self {
                Self((self.0 | other.0) & $all_val)
            }

            #[must_use]
            pub const fn intersection(self, other: Self) -> Self {
                Self(self.0 & other.0)
            }
        }
    };
}

define_mask! {
    /// Allowed transports for a policy entry or capability certificate.
    pub struct TransportMask(u8, all = 0x07) {
        pub const TCP_TLS = 1 << 0;
        pub const VSOCK = 1 << 1;
        pub const SERIAL = 1 << 2;
    }
}

define_mask! {
    /// Fine-grained directory rights mirroring `helios:system/programs.filesystem-right`.
    pub struct DirectoryRightsMask(u8, all = 0x0f) {
        pub const READ = 1 << 0;
        pub const WRITE = 1 << 1;
        pub const MUTATE_DIRECTORY = 1 << 2;
        pub const EXECUTE = 1 << 3;
    }
}

define_mask! {
    /// Fine-grained network rights mirroring `helios:system/programs.network-right`.
    pub struct NetworkRightsMask(u8, all = 0x3f) {
        pub const TCP = 1 << 0;
        pub const UDP = 1 << 1;
        pub const DNS = 1 << 2;
        pub const PRIVILEGED_BIND = 1 << 3;
        pub const MULTICAST = 1 << 4;
        pub const ADMIN = 1 << 5;
    }
}

define_mask! {
    /// Clock rights mirroring `helios:system/programs.clock-right`.
    pub struct ClockRightsMask(u8, all = 0x01) {
        pub const SET_WALL_CLOCK = 1 << 0;
    }
}

define_mask! {
    /// Terminal rights mirroring `helios:system/programs.terminal-right`.
    pub struct TerminalRightsMask(u8, all = 0x07) {
        pub const INPUT = 1 << 0;
        pub const OUTPUT = 1 << 1;
        pub const CONTROL = 1 << 2;
    }
}

define_mask! {
    /// Process-control rights mirroring `helios:system/programs.process-right`.
    pub struct ProcessRightsMask(u8, all = 0x1f) {
        pub const SPAWN = 1 << 0;
        pub const EXEC = 1 << 1;
        pub const FORK = 1 << 2;
        pub const JOIN = 1 << 3;
        pub const SIGNAL = 1 << 4;
    }
}

define_mask! {
    /// Link rights mirroring `helios:system/programs.link-right`.
    pub struct LinkRightsMask(u8, all = 0x0f) {
        pub const SOURCE = 1 << 0;
        pub const TARGET_DIRECTORY = 1 << 1;
        pub const SYMLINK_CREATE = 1 << 2;
        pub const SYMLINK_READ = 1 << 3;
    }
}

define_mask! {
    /// Mount rights mirroring `helios:system/programs.mount-right`.
    pub struct MountRightsMask(u8, all = 0x03) {
        pub const MOUNT = 1 << 0;
        pub const UNMOUNT = 1 << 1;
    }
}

define_mask! {
    /// Device-class rights mirroring `helios:system/programs.device-class`.
    pub struct DeviceClassMask(u8, all = 0x0f) {
        pub const DISPLAY = 1 << 0;
        pub const INPUT = 1 << 1;
        pub const GPU = 1 << 2;
        pub const AUDIO = 1 << 3;
    }
}

/// Directory capability grant rule bounded monotonically by path prefix and rights.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryRule {
    pub source_path: String,
    pub guest_name: String,
    pub rights: DirectoryRightsMask,
}

impl DirectoryRule {
    #[must_use]
    pub fn new(
        source_path: impl Into<String>,
        guest_name: impl Into<String>,
        rights: DirectoryRightsMask,
    ) -> Self {
        Self {
            source_path: source_path.into(),
            guest_name: guest_name.into(),
            rights,
        }
    }

    /// Validates that both paths are normalized absolute paths with no `..` traversal.
    pub fn validate(&self) -> Result<(), AuthError> {
        let src = normalize_abs_path(&self.source_path).ok_or_else(|| AuthError::Malformed {
            detail: format!("invalid directory grant source path `{}`", self.source_path),
        })?;
        let guest = normalize_abs_path(&self.guest_name).ok_or_else(|| AuthError::Malformed {
            detail: format!("invalid directory grant guest name `{}`", self.guest_name),
        })?;
        if src != self.source_path || guest != self.guest_name {
            return Err(AuthError::Malformed {
                detail: format!(
                    "non-canonical directory grant `{}` -> `{}`",
                    self.source_path, self.guest_name
                ),
            });
        }
        Ok(())
    }
}

/// Observation or control scope for an instance-scoped capability.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScopeRule {
    /// Only the worker instance itself.
    Own,
    /// A component moniker subtree (e.g. `"/core/http"`), enforced on strict `/` boundaries.
    Subtree(String),
    /// The entire machine, including kernel records and all instances.
    Machine,
}

impl ScopeRule {
    /// Returns `true` iff `self` is within or equal to `ceiling`.
    #[must_use]
    pub fn is_subset_of(&self, ceiling: &Self) -> bool {
        match (self, ceiling) {
            (_, Self::Machine) => true,
            (Self::Own, Self::Own | Self::Subtree(_)) => true,
            (Self::Subtree(child), Self::Subtree(parent)) => {
                let Some(norm_child) = normalize_abs_path(child) else {
                    return false;
                };
                let Some(norm_parent) = normalize_abs_path(parent) else {
                    return false;
                };
                path_is_prefix(&norm_parent, &norm_child)
            }
            (Self::Machine, Self::Own | Self::Subtree(_)) => false,
            (Self::Subtree(_), Self::Own) => false,
        }
    }

    #[must_use]
    pub fn intersect(&self, ceiling: &Self) -> Option<Self> {
        match (self, ceiling) {
            (other, Self::Machine) => Some(other.clone()),
            (Self::Machine, other) => Some(other.clone()),
            (Self::Own, _) | (_, Self::Own) => Some(Self::Own),
            (Self::Subtree(a), Self::Subtree(b)) => {
                let na = normalize_abs_path(a)?;
                let nb = normalize_abs_path(b)?;
                if path_is_prefix(&nb, &na) {
                    Some(Self::Subtree(na))
                } else if path_is_prefix(&na, &nb) {
                    Some(Self::Subtree(nb))
                } else {
                    None
                }
            }
        }
    }
}

/// Fine-grained capability set negotiated for one `inspector-worker` session.
///
/// `machine-right.identity` is intentionally unrepresentable here so a session
/// worker can never be granted access to the node's `MachineIdentity` signing key.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionGrants {
    pub directories: Vec<DirectoryRule>,
    pub network: NetworkRightsMask,
    pub clock: ClockRightsMask,
    pub terminal: TerminalRightsMask,
    pub process: ProcessRightsMask,
    pub link: LinkRightsMask,
    pub mount: MountRightsMask,
    pub devices: DeviceClassMask,
    pub inspect_read: Option<ScopeRule>,
    pub trace_read: Option<ScopeRule>,
    pub profile_read: Option<ScopeRule>,
    pub diagnostics_control: bool,
    pub instance_control: Option<ScopeRule>,
    pub settings_write: bool,
    pub machine_control: bool,
    pub virtualize: bool,
    pub component_control: Option<ScopeRule>,
}

impl SessionGrants {
    /// Empty authority (`ProcessAuthority::empty()`).
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Maximum capability ceiling permitted for an `inspector-worker` session
    /// (matches `components/inspector/worker/component.toml`; omits
    /// `machine.identity`).
    #[must_use]
    pub fn full_worker_ceiling() -> Self {
        Self {
            directories: vec![DirectoryRule::new("/", "/", DirectoryRightsMask::ALL)],
            network: NetworkRightsMask::ALL,
            clock: ClockRightsMask::ALL,
            terminal: TerminalRightsMask::ALL,
            process: ProcessRightsMask::ALL,
            link: LinkRightsMask::ALL,
            mount: MountRightsMask::ALL,
            devices: DeviceClassMask::ALL,
            inspect_read: Some(ScopeRule::Machine),
            trace_read: Some(ScopeRule::Machine),
            profile_read: Some(ScopeRule::Machine),
            diagnostics_control: true,
            instance_control: Some(ScopeRule::Machine),
            settings_write: true,
            machine_control: true,
            virtualize: true,
            component_control: Some(ScopeRule::Machine),
        }
    }

    /// Validates all internal path invariants.
    pub fn validate(&self) -> Result<(), AuthError> {
        for dir in &self.directories {
            dir.validate()?;
        }
        for scope in [
            self.inspect_read.as_ref(),
            self.trace_read.as_ref(),
            self.profile_read.as_ref(),
            self.instance_control.as_ref(),
            self.component_control.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if let ScopeRule::Subtree(moniker) = scope {
                let norm = normalize_abs_path(moniker).ok_or_else(|| AuthError::Malformed {
                    detail: format!("invalid scope moniker `{moniker}`"),
                })?;
                if norm != *moniker {
                    return Err(AuthError::Malformed {
                        detail: format!("non-canonical scope moniker `{moniker}`"),
                    });
                }
            }
        }
        Ok(())
    }

    /// Returns `Ok(())` iff every capability in `self` is monotonically bounded
    /// by `ceiling`; otherwise returns [`AuthError::CapabilityEscalation`] naming
    /// the escalated dimension.
    pub fn check_subset_of(&self, ceiling: &Self) -> Result<(), AuthError> {
        self.validate()?;
        ceiling.validate()?;

        for req_dir in &self.directories {
            if req_dir.rights.is_empty() {
                continue;
            }
            let mut covered = DirectoryRightsMask::EMPTY;
            for ceil_dir in &ceiling.directories {
                if path_is_prefix(&ceil_dir.source_path, &req_dir.source_path) {
                    covered = covered.union(ceil_dir.rights);
                }
            }
            if !req_dir.rights.is_subset_of(covered) {
                return Err(AuthError::CapabilityEscalation {
                    dimension: "directories",
                    detail: format!(
                        "directory `{}` requests rights {:#x}, exceeding ceiling {:#x}",
                        req_dir.source_path,
                        req_dir.rights.bits(),
                        covered.bits()
                    ),
                });
            }
        }

        if !self.network.is_subset_of(ceiling.network) {
            return Err(AuthError::CapabilityEscalation {
                dimension: "network",
                detail: format!(
                    "network rights {:#x} exceed ceiling {:#x}",
                    self.network.bits(),
                    ceiling.network.bits()
                ),
            });
        }
        if !self.clock.is_subset_of(ceiling.clock) {
            return Err(AuthError::CapabilityEscalation {
                dimension: "clock",
                detail: "clock rights exceed ceiling".to_owned(),
            });
        }
        if !self.terminal.is_subset_of(ceiling.terminal) {
            return Err(AuthError::CapabilityEscalation {
                dimension: "terminal",
                detail: "terminal rights exceed ceiling".to_owned(),
            });
        }
        if !self.process.is_subset_of(ceiling.process) {
            return Err(AuthError::CapabilityEscalation {
                dimension: "process",
                detail: "process rights exceed ceiling".to_owned(),
            });
        }
        if !self.link.is_subset_of(ceiling.link) {
            return Err(AuthError::CapabilityEscalation {
                dimension: "link",
                detail: "link rights exceed ceiling".to_owned(),
            });
        }
        if !self.mount.is_subset_of(ceiling.mount) {
            return Err(AuthError::CapabilityEscalation {
                dimension: "mount",
                detail: "mount rights exceed ceiling".to_owned(),
            });
        }
        if !self.devices.is_subset_of(ceiling.devices) {
            return Err(AuthError::CapabilityEscalation {
                dimension: "devices",
                detail: "device classes exceed ceiling".to_owned(),
            });
        }

        check_scope_subset("inspect-read", &self.inspect_read, &ceiling.inspect_read)?;
        check_scope_subset("trace-read", &self.trace_read, &ceiling.trace_read)?;
        check_scope_subset("profile-read", &self.profile_read, &ceiling.profile_read)?;
        if self.diagnostics_control && !ceiling.diagnostics_control {
            return Err(AuthError::CapabilityEscalation {
                dimension: "diagnostics-control",
                detail: "diagnostics control exceeds ceiling".to_owned(),
            });
        }
        check_scope_subset(
            "instance-control",
            &self.instance_control,
            &ceiling.instance_control,
        )?;
        if self.settings_write && !ceiling.settings_write {
            return Err(AuthError::CapabilityEscalation {
                dimension: "settings-write",
                detail: "settings write exceeds ceiling".to_owned(),
            });
        }
        if self.machine_control && !ceiling.machine_control {
            return Err(AuthError::CapabilityEscalation {
                dimension: "machine-control",
                detail: "machine control exceeds ceiling".to_owned(),
            });
        }
        if self.virtualize && !ceiling.virtualize {
            return Err(AuthError::CapabilityEscalation {
                dimension: "virtualize",
                detail: "virtualize right exceeds ceiling".to_owned(),
            });
        }
        check_scope_subset(
            "component-control",
            &self.component_control,
            &ceiling.component_control,
        )?;

        Ok(())
    }

    /// Monotonically narrows `self` to `requested`, rejecting any widening.
    pub fn attenuate(&self, requested: &Self) -> Result<Self, AuthError> {
        requested.check_subset_of(self)?;
        Ok(requested.clone())
    }

    /// Computes the monotonic intersection of `self` and `ceiling`.
    #[must_use]
    pub fn intersect(&self, ceiling: &Self) -> Self {
        let mut directories = Vec::new();
        for dir in &self.directories {
            let mut covered = DirectoryRightsMask::EMPTY;
            for ceil in &ceiling.directories {
                if path_is_prefix(&ceil.source_path, &dir.source_path) {
                    covered = covered.union(ceil.rights);
                }
            }
            let rights = dir.rights.intersection(covered);
            if !rights.is_empty() {
                directories.push(DirectoryRule {
                    source_path: dir.source_path.clone(),
                    guest_name: dir.guest_name.clone(),
                    rights,
                });
            }
        }
        Self {
            directories,
            network: self.network.intersection(ceiling.network),
            clock: self.clock.intersection(ceiling.clock),
            terminal: self.terminal.intersection(ceiling.terminal),
            process: self.process.intersection(ceiling.process),
            link: self.link.intersection(ceiling.link),
            mount: self.mount.intersection(ceiling.mount),
            devices: self.devices.intersection(ceiling.devices),
            inspect_read: intersect_opt_scope(&self.inspect_read, &ceiling.inspect_read),
            trace_read: intersect_opt_scope(&self.trace_read, &ceiling.trace_read),
            profile_read: intersect_opt_scope(&self.profile_read, &ceiling.profile_read),
            diagnostics_control: self.diagnostics_control && ceiling.diagnostics_control,
            instance_control: intersect_opt_scope(
                &self.instance_control,
                &ceiling.instance_control,
            ),
            settings_write: self.settings_write && ceiling.settings_write,
            machine_control: self.machine_control && ceiling.machine_control,
            virtualize: self.virtualize && ceiling.virtualize,
            component_control: intersect_opt_scope(
                &self.component_control,
                &ceiling.component_control,
            ),
        }
    }
}

fn check_scope_subset(
    dimension: &'static str,
    child: &Option<ScopeRule>,
    parent: &Option<ScopeRule>,
) -> Result<(), AuthError> {
    match (child, parent) {
        (None, _) => Ok(()),
        (Some(_), None) => Err(AuthError::CapabilityEscalation {
            dimension,
            detail: format!("{dimension} requested without parent ceiling grant"),
        }),
        (Some(c), Some(p)) if c.is_subset_of(p) => Ok(()),
        (Some(c), Some(p)) => Err(AuthError::CapabilityEscalation {
            dimension,
            detail: format!("{dimension} scope {c:?} exceeds ceiling {p:?}"),
        }),
    }
}

fn intersect_opt_scope(a: &Option<ScopeRule>, b: &Option<ScopeRule>) -> Option<ScopeRule> {
    match (a, b) {
        (Some(sa), Some(sb)) => sa.intersect(sb),
        _ => None,
    }
}

/// Static Ed25519 key authorized directly in [`AuthPolicy`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedStaticKey {
    pub label: String,
    pub public_key: [u8; 32],
    pub grants: SessionGrants,
    pub allowed_transports: TransportMask,
}

/// Authority CA Ed25519 public key trusted to issue short-lived [`CapabilityCert`]s.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedAuthorityCa {
    pub label: String,
    pub public_key: [u8; 32],
    pub ceiling: SessionGrants,
    /// Maximum allowed lifetime (`expires_at_unix - not_before_unix`), in seconds.
    pub max_ttl_secs: u64,
    pub allowed_transports: TransportMask,
}

/// Policy file staged into bootfs/VFS at [`INSPECTOR_POLICY_PATH`] and loaded
/// exclusively by `inspector-host`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthPolicy {
    pub version: u16,
    pub static_keys: Vec<AuthorizedStaticKey>,
    pub trusted_cas: Vec<TrustedAuthorityCa>,
}

impl AuthPolicy {
    #[must_use]
    pub fn empty() -> Self {
        Self {
            version: AUTH_PROTOCOL_VERSION,
            static_keys: Vec::new(),
            trusted_cas: Vec::new(),
        }
    }

    /// Creates a policy authorizing one static Ed25519 key across all transports
    /// up to [`SessionGrants::full_worker_ceiling`].
    #[must_use]
    pub fn single_static_key(label: impl Into<String>, public_key: [u8; 32]) -> Self {
        Self {
            version: AUTH_PROTOCOL_VERSION,
            static_keys: vec![AuthorizedStaticKey {
                label: label.into(),
                public_key,
                grants: SessionGrants::full_worker_ceiling(),
                allowed_transports: TransportMask::ALL,
            }],
            trusted_cas: Vec::new(),
        }
    }

    pub fn encode_postcard(&self) -> Result<Vec<u8>, AuthError> {
        postcard::to_allocvec(self).map_err(|source| AuthError::Encode {
            context: "AuthPolicy",
            source,
        })
    }

    pub fn decode_postcard(bytes: &[u8]) -> Result<Self, AuthError> {
        let policy: Self = postcard::from_bytes(bytes).map_err(|source| AuthError::Decode {
            context: "AuthPolicy",
            source,
        })?;
        if policy.version != AUTH_PROTOCOL_VERSION {
            return Err(AuthError::UnsupportedVersion {
                version: policy.version,
            });
        }
        for key in &policy.static_keys {
            key.grants.validate()?;
        }
        for ca in &policy.trusted_cas {
            ca.ceiling.validate()?;
        }
        Ok(policy)
    }
}

/// Supported operator authentication public-key algorithms.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuthPublicKey {
    /// Raw 32-byte Ed25519 verifying key.
    Ed25519([u8; 32]),
    /// SEC1-compressed 33-byte NIST P-256 public key (used by macOS Touch ID
    /// and software P-256 keys).
    P256(#[serde(with = "serde_bytes_33")] [u8; 33]),
    /// FIDO2 security key using Ed25519 (`sk-ssh-ed25519@openssh.com`).
    Fido2Ed25519 {
        public_key: [u8; 32],
        application: String,
        require_uv: bool,
    },
    /// FIDO2 security key using NIST P-256 (`sk-ecdsa-sha2-nistp256@openssh.com`).
    Fido2P256 {
        #[serde(with = "serde_bytes_33")]
        public_key: [u8; 33],
        application: String,
        require_uv: bool,
    },
}

impl AuthPublicKey {
    /// Validates the cryptographic point / key encoding and FIDO2 parameters.
    pub fn validate(&self) -> Result<(), AuthError> {
        match self {
            Self::Ed25519(bytes) => {
                VerifyingKey::from_bytes(bytes).map_err(|_| AuthError::Malformed {
                    detail: "invalid Ed25519 public key".to_owned(),
                })?;
            }
            Self::P256(sec1) => {
                validate_compressed_p256_sec1(sec1)?;
            }
            Self::Fido2Ed25519 {
                public_key,
                application,
                ..
            } => {
                if application.is_empty() {
                    return Err(AuthError::Malformed {
                        detail: "FIDO2 application string must not be empty".to_owned(),
                    });
                }
                VerifyingKey::from_bytes(public_key).map_err(|_| AuthError::Malformed {
                    detail: "invalid FIDO2 Ed25519 public key".to_owned(),
                })?;
            }
            Self::Fido2P256 {
                public_key,
                application,
                ..
            } => {
                if application.is_empty() {
                    return Err(AuthError::Malformed {
                        detail: "FIDO2 application string must not be empty".to_owned(),
                    });
                }
                validate_compressed_p256_sec1(public_key)?;
            }
        }
        Ok(())
    }

    /// Short stable algorithm identifier for diagnostics and CLI tables.
    #[must_use]
    pub const fn algorithm_name(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "ed25519",
            Self::P256(_) => "p256",
            Self::Fido2Ed25519 { .. } => "fido2-ed25519",
            Self::Fido2P256 { .. } => "fido2-p256",
        }
    }

    /// Raw public-key bytes (32 bytes for Ed25519, 33 bytes SEC1 compressed for P-256).
    #[must_use]
    pub fn raw_key_bytes(&self) -> &[u8] {
        match self {
            Self::Ed25519(pk) | Self::Fido2Ed25519 { public_key: pk, .. } => pk,
            Self::P256(pk) | Self::Fido2P256 { public_key: pk, .. } => pk,
        }
    }

    /// Canonical SHA-256 fingerprint covering the algorithm, key bytes, and
    /// FIDO2 relying-party parameters.
    #[must_use]
    pub fn fingerprint_sha256(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.algorithm_name().as_bytes());
        hasher.update([0u8]);
        hasher.update(self.raw_key_bytes());
        match self {
            Self::Fido2Ed25519 {
                application,
                require_uv,
                ..
            }
            | Self::Fido2P256 {
                application,
                require_uv,
                ..
            } => {
                hasher.update((application.len() as u32).to_be_bytes());
                hasher.update(application.as_bytes());
                hasher.update([u8::from(*require_uv)]);
            }
            Self::Ed25519(_) | Self::P256(_) => {}
        }
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }
}

/// Hash algorithm recorded inside an OpenSSH `SSHSIG` signature envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SshSigHashAlg {
    Sha256,
    Sha512,
}

impl SshSigHashAlg {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }
}

/// How the signed challenge bytes are framed into the FIDO2 `clientDataHash`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Fido2MessageMode {
    /// Native CTAP2 assertion where `clientDataHash = SHA256(message)`.
    Direct,
    /// OpenSSH `PROTOCOL.sshsig` + `PROTOCOL.u2f` assertion produced by
    /// `ssh-keygen -Y sign -n helios.auth`, where
    /// `clientDataHash = SHA256(sshsig_wrapper("helios.auth", hash_alg, message))`.
    SshSig { hash_alg: SshSigHashAlg },
}

/// Cryptographic proof of possession for an [`AuthPublicKey`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthProof {
    Ed25519(#[serde(with = "serde_bytes_64")] [u8; 64]),
    /// Fixed-size 64-byte big-endian `r || s` ECDSA SHA-256 signature over NIST P-256.
    P256(#[serde(with = "serde_bytes_64")] [u8; 64]),
    /// FIDO2 Ed25519 hardware assertion (`SHA256(application) || flags || counter || clientDataHash`).
    Fido2Ed25519 {
        flags: u8,
        counter: u32,
        #[serde(with = "serde_bytes_64")]
        signature: [u8; 64],
        mode: Fido2MessageMode,
    },
    /// FIDO2 P-256 hardware assertion (`SHA256(application) || flags || counter || clientDataHash`),
    /// with fixed-size 64-byte `r || s` signature.
    Fido2P256 {
        flags: u8,
        counter: u32,
        #[serde(with = "serde_bytes_64")]
        signature: [u8; 64],
        mode: Fido2MessageMode,
    },
}

/// Authorized hardware-backed or software operator account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedAccount {
    pub username: String,
    pub public_key: AuthPublicKey,
    pub grants: SessionGrants,
    pub allowed_transports: TransportMask,
}

impl AuthorizedAccount {
    /// Validates username, public key, and capability grants.
    pub fn validate(&self) -> Result<(), AuthError> {
        if self.username.is_empty() {
            return Err(AuthError::Malformed {
                detail: "authorized account username must not be empty".to_owned(),
            });
        }
        self.public_key.validate()?;
        self.grants.validate()?;
        Ok(())
    }
}

/// Companion policy file staged at [`HELIOS_ACCOUNTS_POLICY_PATH`] containing
/// authorized operator accounts (Touch ID, FIDO2, P-256, Ed25519).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountPolicy {
    pub version: u16,
    pub accounts: Vec<AuthorizedAccount>,
}

impl AccountPolicy {
    #[must_use]
    pub fn empty() -> Self {
        Self {
            version: AUTH_PROTOCOL_VERSION,
            accounts: Vec::new(),
        }
    }

    #[must_use]
    pub fn single_account(account: AuthorizedAccount) -> Self {
        Self {
            version: AUTH_PROTOCOL_VERSION,
            accounts: vec![account],
        }
    }

    pub fn encode_postcard(&self) -> Result<Vec<u8>, AuthError> {
        for account in &self.accounts {
            account.validate()?;
        }
        postcard::to_allocvec(self).map_err(|source| AuthError::Encode {
            context: "AccountPolicy",
            source,
        })
    }

    pub fn decode_postcard(bytes: &[u8]) -> Result<Self, AuthError> {
        let policy: Self = postcard::from_bytes(bytes).map_err(|source| AuthError::Decode {
            context: "AccountPolicy",
            source,
        })?;
        if policy.version != AUTH_PROTOCOL_VERSION {
            return Err(AuthError::UnsupportedVersion {
                version: policy.version,
            });
        }
        for account in &policy.accounts {
            account.validate()?;
        }
        Ok(policy)
    }

    #[must_use]
    pub fn find_account(&self, username: &str) -> Option<&AuthorizedAccount> {
        self.accounts.iter().find(|acct| acct.username == username)
    }
}

/// Domain-separated on-screen guest terminal login challenge emitted by the
/// guest console authenticator and bound to the guest's `MachineIdentity`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleLoginChallenge {
    pub request_id: u64,
    pub username: String,
    pub machine_public_key: [u8; 32],
    pub challenge_nonce: [u8; 32],
    pub issued_at_unix: u64,
}

impl ConsoleLoginChallenge {
    pub fn encode_postcard(&self) -> Result<Vec<u8>, AuthError> {
        postcard::to_allocvec(self).map_err(|source| AuthError::Encode {
            context: "ConsoleLoginChallenge",
            source,
        })
    }

    pub fn decode_postcard(bytes: &[u8]) -> Result<Self, AuthError> {
        postcard::from_bytes(bytes).map_err(|source| AuthError::Decode {
            context: "ConsoleLoginChallenge",
            source,
        })
    }
}

/// Client response proving possession of the operator account key for a
/// [`ConsoleLoginChallenge`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleLoginProof {
    pub request_id: u64,
    pub username: String,
    pub public_key: AuthPublicKey,
    pub proof: AuthProof,
}

/// Host broker decision written to [`CONSOLE_AUTH_REPLY_PATH`] in response to a
/// [`ConsoleLoginChallenge`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConsoleLoginAuthReply {
    Approved(ConsoleLoginProof),
    Rejected { request_id: u64, reason: String },
}

impl ConsoleLoginAuthReply {
    #[must_use]
    pub const fn request_id(&self) -> u64 {
        match self {
            Self::Approved(proof) => proof.request_id,
            Self::Rejected { request_id, .. } => *request_id,
        }
    }

    pub fn encode_postcard(&self) -> Result<Vec<u8>, AuthError> {
        postcard::to_allocvec(self).map_err(|source| AuthError::Encode {
            context: "ConsoleLoginAuthReply",
            source,
        })
    }

    pub fn decode_postcard(bytes: &[u8]) -> Result<Self, AuthError> {
        postcard::from_bytes(bytes).map_err(|source| AuthError::Decode {
            context: "ConsoleLoginAuthReply",
            source,
        })
    }
}

/// Verified operator account session returned by [`verify_console_login`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAccountSession {
    pub username: String,
    pub public_key: AuthPublicKey,
    pub grants: SessionGrants,
}

/// Signed body of a short-lived Authority CA [`CapabilityCert`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityCertPayload {
    pub version: u16,
    pub principal: String,
    pub subject_public_key: [u8; 32],
    /// Optional target node pin (`MachineIdentity` Ed25519 public key).
    pub node_public_key: Option<[u8; 32]>,
    pub not_before_unix: u64,
    pub expires_at_unix: u64,
    pub grants: SessionGrants,
    pub allowed_transports: TransportMask,
}

/// Short-lived Authority CA-signed Ed25519 capability certificate (`postcard`,
/// zero X.509 parsing).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityCert {
    pub payload: CapabilityCertPayload,
    pub ca_public_key: [u8; 32],
    #[serde(with = "serde_bytes_64")]
    pub ca_signature: [u8; 64],
}

impl CapabilityCert {
    /// Signs `payload` with the Authority CA's Ed25519 signing key.
    pub fn issue(
        ca_signing_key: &SigningKey,
        payload: CapabilityCertPayload,
    ) -> Result<Self, AuthError> {
        payload.grants.validate()?;
        let encoded = postcard::to_allocvec(&payload).map_err(|source| AuthError::Encode {
            context: "CapabilityCertPayload",
            source,
        })?;
        let mut msg = Vec::with_capacity(CAPABILITY_CERT_DOMAIN.len() + encoded.len());
        msg.extend_from_slice(CAPABILITY_CERT_DOMAIN);
        msg.extend_from_slice(&encoded);
        let sig = ca_signing_key.sign(&msg);
        Ok(Self {
            payload,
            ca_public_key: ca_signing_key.verifying_key().to_bytes(),
            ca_signature: sig.to_bytes(),
        })
    }

    /// Encodes this certificate to canonical postcard bytes.
    pub fn encode_postcard(&self) -> Result<Vec<u8>, AuthError> {
        postcard::to_allocvec(self).map_err(|source| AuthError::Encode {
            context: "CapabilityCert",
            source,
        })
    }

    /// Decodes a certificate from canonical postcard bytes.
    pub fn decode_postcard(bytes: &[u8]) -> Result<Self, AuthError> {
        postcard::from_bytes(bytes).map_err(|source| AuthError::Decode {
            context: "CapabilityCert",
            source,
        })
    }

    /// SHA-256 commitment over the certificate's canonical bytes, used to chain
    /// offline [`AttenuationLink`] signatures.
    pub fn commitment_hash(&self) -> Result<[u8; 32], AuthError> {
        let encoded = self.encode_postcard()?;
        let digest = Sha256::digest(&encoded);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }

    /// Produces an offline monotonically attenuated delegation link chained
    /// onto `self` and `prior_links`, signed by `parent_signing_key`.
    pub fn attenuate(
        &self,
        prior_links: &[AttenuationLink],
        parent_signing_key: &SigningKey,
        payload: AttenuationPayload,
    ) -> Result<AttenuationLink, AuthError> {
        payload.grants.validate()?;
        let prev_hash = match prior_links.last() {
            Some(last) => last.commitment_hash()?,
            None => self.commitment_hash()?,
        };
        AttenuationLink::sign(parent_signing_key, prev_hash, payload)
    }
}

/// Signed body of one offline monotonic attenuation link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttenuationPayload {
    pub delegate_public_key: [u8; 32],
    /// Optional narrower target node pin; cannot replace or remove a parent pin.
    pub node_public_key: Option<[u8; 32]>,
    pub expires_at_unix: u64,
    pub grants: SessionGrants,
    pub allowed_transports: TransportMask,
}

/// Offline monotonic attenuation link chaining from a [`CapabilityCert`] or a
/// preceding [`AttenuationLink`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttenuationLink {
    pub payload: AttenuationPayload,
    #[serde(with = "serde_bytes_64")]
    pub signature: [u8; 64],
}

impl AttenuationLink {
    pub fn sign(
        parent_signing_key: &SigningKey,
        prev_hash: [u8; 32],
        payload: AttenuationPayload,
    ) -> Result<Self, AuthError> {
        payload.grants.validate()?;
        let encoded = postcard::to_allocvec(&payload).map_err(|source| AuthError::Encode {
            context: "AttenuationPayload",
            source,
        })?;
        let mut msg =
            Vec::with_capacity(ATTENUATION_LINK_DOMAIN.len() + prev_hash.len() + encoded.len());
        msg.extend_from_slice(ATTENUATION_LINK_DOMAIN);
        msg.extend_from_slice(&prev_hash);
        msg.extend_from_slice(&encoded);
        let sig = parent_signing_key.sign(&msg);
        Ok(Self {
            payload,
            signature: sig.to_bytes(),
        })
    }

    pub fn commitment_hash(&self) -> Result<[u8; 32], AuthError> {
        let encoded = postcard::to_allocvec(self).map_err(|source| AuthError::Encode {
            context: "AttenuationLink",
            source,
        })?;
        let digest = Sha256::digest(&encoded);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }
}

/// Client credential presented inside [`ClientAuth`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientCredential {
    StaticKey {
        public_key: [u8; 32],
        /// Optional narrower grants requested below the policy entry's ceiling.
        requested_grants: Option<SessionGrants>,
    },
    CapabilityCert {
        cert: CapabilityCert,
        attenuations: Vec<AttenuationLink>,
    },
    /// Operator account backed by Touch ID (P-256), FIDO2 security key, or
    /// software Ed25519/P-256 credentials.
    Account {
        username: String,
        public_key: AuthPublicKey,
        /// Optional narrower grants requested below the account's ceiling.
        requested_grants: Option<SessionGrants>,
    },
}

/// Client-to-server handshake opener sent before [`ServerHello`] so serial and
/// socket listeners never emit binary framing before a client begins auth.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHello {
    pub protocol_version: u16,
}

/// Server-to-client handshake message signed by `helios:system/machine-identity`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerHello {
    pub protocol_version: u16,
    pub transport: TransportKind,
    pub machine_public_key: [u8; 32],
    pub server_nonce: [u8; 32],
    pub server_unix_time: u64,
    pub tls_binding_required: bool,
    #[serde(with = "serde_bytes_64")]
    pub machine_signature: [u8; 64],
}

/// Client-to-server authentication message bound to the server's `MachineIdentity`,
/// nonce, transport, and (on `tcp+tls`) RFC 8446 `tls-exporter` channel binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientAuth {
    pub credential: ClientCredential,
    pub channel_binding: Option<[u8; 32]>,
    pub client_nonce: [u8; 32],
    pub proof: AuthProof,
}

/// Machine-readable reason code when `inspector-host` rejects authentication.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthRejectCode {
    UnsupportedVersion,
    UnknownKey,
    UntrustedCa,
    InvalidSignature,
    Expired,
    NotYetValid,
    TtlExceeded,
    WrongNode,
    WrongTransport,
    WrongChannelBinding,
    CapabilityEscalation,
    ChainTooDeep,
    Malformed,
    Internal,
}

/// Final server decision after verifying [`ClientAuth`] and spawning `inspector-worker`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerAuthResult {
    Accepted {
        granted: SessionGrants,
        session_id: u64,
    },
    Rejected {
        code: AuthRejectCode,
        detail: String,
    },
}

/// Control-channel request from zero-authority `inspector-tls` to `inspector-host`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TlsControlRequest {
    /// Request `inspector-host` to generate a fresh CSPRNG `server_nonce` and
    /// sign the TLS 1.3 channel binding and peer ephemeral SPKI digest using
    /// `helios:system/machine-identity`.
    SignHandshake {
        channel_binding: [u8; 32],
        tls_spki_sha256: [u8; 32],
    },
    /// Request `inspector-host` to verify [`ClientAuth`], spawn the attenuated
    /// `inspector-worker` bound to the session's data IPC channel, and return
    /// the decision.
    Authenticate {
        server_hello: ServerHello,
        channel_binding: [u8; 32],
        client_auth: Box<ClientAuth>,
    },
}

/// Control-channel response from `inspector-host` to `inspector-tls`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TlsControlResponse {
    HandshakeSigned(ServerHello),
    AuthDecision(ServerAuthResult),
    Error(String),
}

/// Verified session metadata returned by [`verify_client_auth`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSession {
    pub principal: String,
    pub leaf_public_key: [u8; 32],
    pub granted: SessionGrants,
}

/// Typed authentication and handshake verification errors.
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("unsupported inspector auth protocol version {version}")]
    UnsupportedVersion { version: u16 },
    #[error("transport mismatch: expected {expected:?}, got {actual:?}")]
    TransportMismatch {
        expected: TransportKind,
        actual: TransportKind,
    },
    #[error("client key is not authorized by inspector policy")]
    UnknownKey,
    #[error("operator account `{username}` is not authorized")]
    UnknownAccount { username: String },
    #[error("capability certificate issuer CA is not trusted")]
    UntrustedCa,
    #[error("signature verification failed ({context})")]
    InvalidSignature { context: &'static str },
    #[error("FIDO2 authenticator assertion is missing required User Presence (UP) flag")]
    UserPresenceRequired,
    #[error("FIDO2 authenticator assertion is missing required User Verification (UV) flag")]
    UserVerificationRequired,
    #[error("login challenge mismatch: {detail}")]
    ChallengeMismatch { detail: String },
    #[error("client credential signing failed: {detail}")]
    SigningFailed { detail: String },
    #[error("credential expired at unix timestamp {expires_at} (now {now})")]
    Expired { expires_at: u64, now: u64 },
    #[error("credential is not valid until unix timestamp {not_before} (now {now})")]
    NotYetValid { not_before: u64, now: u64 },
    #[error("certificate lifetime {ttl}s exceeds CA max TTL {max_ttl}s")]
    TtlExceeded { ttl: u64, max_ttl: u64 },
    #[error("credential is pinned to a different node MachineIdentity")]
    WrongNode,
    #[error("credential is not permitted on transport {transport:?}")]
    WrongTransport { transport: TransportKind },
    #[error("TLS channel binding missing or mismatched")]
    WrongChannelBinding,
    #[error("capability escalation in {dimension}: {detail}")]
    CapabilityEscalation {
        dimension: &'static str,
        detail: String,
    },
    #[error("attenuation chain length {depth} exceeds maximum {MAX_ATTENUATION_CHAIN_DEPTH}")]
    ChainTooDeep { depth: usize },
    #[error("malformed auth payload: {detail}")]
    Malformed { detail: String },
    #[error("remote rejected authentication ({code:?}): {detail}")]
    Rejected {
        code: AuthRejectCode,
        detail: String,
    },
    #[error("failed to encode {context}: {source}")]
    Encode {
        context: &'static str,
        #[source]
        source: postcard::Error,
    },
    #[error("failed to decode {context}: {source}")]
    Decode {
        context: &'static str,
        #[source]
        source: postcard::Error,
    },
    #[error("authentication transport I/O failed during {operation}: {source}")]
    Io {
        operation: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("peer closed transport before completing authentication")]
    UnexpectedEof,
}

impl AuthError {
    #[must_use]
    pub const fn reject_code(&self) -> AuthRejectCode {
        match self {
            Self::UnsupportedVersion { .. } => AuthRejectCode::UnsupportedVersion,
            Self::UnknownKey | Self::UnknownAccount { .. } => AuthRejectCode::UnknownKey,
            Self::UntrustedCa => AuthRejectCode::UntrustedCa,
            Self::InvalidSignature { .. }
            | Self::UserPresenceRequired
            | Self::UserVerificationRequired
            | Self::ChallengeMismatch { .. } => AuthRejectCode::InvalidSignature,
            Self::Expired { .. } => AuthRejectCode::Expired,
            Self::NotYetValid { .. } => AuthRejectCode::NotYetValid,
            Self::TtlExceeded { .. } => AuthRejectCode::TtlExceeded,
            Self::WrongNode => AuthRejectCode::WrongNode,
            Self::WrongTransport { .. } | Self::TransportMismatch { .. } => {
                AuthRejectCode::WrongTransport
            }
            Self::WrongChannelBinding => AuthRejectCode::WrongChannelBinding,
            Self::CapabilityEscalation { .. } => AuthRejectCode::CapabilityEscalation,
            Self::ChainTooDeep { .. } => AuthRejectCode::ChainTooDeep,
            Self::Malformed { .. } | Self::Decode { .. } => AuthRejectCode::Malformed,
            Self::Rejected { code, .. } => *code,
            Self::SigningFailed { .. }
            | Self::Encode { .. }
            | Self::Io { .. }
            | Self::UnexpectedEof => AuthRejectCode::Internal,
        }
    }
}

/// On-demand signing callback used by hardware-backed operator accounts
/// (Touch ID, FIDO2 security keys, or software P-256/Ed25519 keys).
pub type AccountProofSigner = Arc<dyn Fn(&[u8]) -> Result<AuthProof, AuthError> + Send + Sync>;

/// Client-side credential used to authenticate a session.
#[derive(Clone)]
pub enum ClientIdentity {
    StaticKey {
        signing_key: [u8; 32],
        requested_grants: Option<SessionGrants>,
    },
    CapabilityCert {
        signing_key: [u8; 32],
        cert: Box<CapabilityCert>,
        attenuations: Vec<AttenuationLink>,
    },
    Account {
        username: String,
        public_key: AuthPublicKey,
        requested_grants: Option<SessionGrants>,
        signer: AccountProofSigner,
    },
}

impl std::fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StaticKey {
                requested_grants, ..
            } => f
                .debug_struct("ClientIdentity::StaticKey")
                .field("public_key", &self.public_key())
                .field("requested_grants", requested_grants)
                .finish(),
            Self::CapabilityCert {
                cert, attenuations, ..
            } => f
                .debug_struct("ClientIdentity::CapabilityCert")
                .field("principal", &cert.payload.principal)
                .field("attenuations", &attenuations.len())
                .finish(),
            Self::Account {
                username,
                public_key,
                requested_grants,
                ..
            } => f
                .debug_struct("ClientIdentity::Account")
                .field("username", username)
                .field("algorithm", &public_key.algorithm_name())
                .field("requested_grants", requested_grants)
                .finish(),
        }
    }
}

impl ClientIdentity {
    /// Creates a static-key client identity from a raw 32-byte Ed25519 seed.
    #[must_use]
    pub fn from_static_seed(seed: [u8; 32]) -> Self {
        Self::StaticKey {
            signing_key: seed,
            requested_grants: None,
        }
    }

    /// Creates a static-key client identity requesting an explicit narrowed grant set.
    #[must_use]
    pub fn from_static_seed_with_grants(seed: [u8; 32], grants: SessionGrants) -> Self {
        Self::StaticKey {
            signing_key: seed,
            requested_grants: Some(grants),
        }
    }

    /// Creates a capability-certificate client identity from the subject/delegate
    /// 32-byte Ed25519 seed, CA-signed [`CapabilityCert`], and optional offline
    /// attenuation chain.
    #[must_use]
    pub fn from_capability_cert(
        seed: [u8; 32],
        cert: CapabilityCert,
        attenuations: Vec<AttenuationLink>,
    ) -> Self {
        Self::CapabilityCert {
            signing_key: seed,
            cert: Box::new(cert),
            attenuations,
        }
    }

    /// Creates an operator-account client identity whose challenges are signed
    /// on demand by `signer` (e.g. Touch ID or a FIDO2 security key).
    #[must_use]
    pub fn from_account_signer(
        username: impl Into<String>,
        public_key: AuthPublicKey,
        requested_grants: Option<SessionGrants>,
        signer: AccountProofSigner,
    ) -> Self {
        Self::Account {
            username: username.into(),
            public_key,
            requested_grants,
            signer,
        }
    }

    /// Loads a raw 32-byte Ed25519 secret seed file (e.g. `inspector-client-secret.key`).
    pub fn from_seed_file(path: &std::path::Path) -> Result<Self, AuthError> {
        let bytes = std::fs::read(path).map_err(|source| AuthError::Io {
            operation: "read client identity seed file",
            source,
        })?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|raw: Vec<u8>| AuthError::Malformed {
                detail: format!(
                    "client identity seed file `{}` must be 32 bytes, found {}",
                    path.display(),
                    raw.len()
                ),
            })?;
        Ok(Self::from_static_seed(seed))
    }

    #[must_use]
    pub fn public_key(&self) -> [u8; 32] {
        match self {
            Self::StaticKey { signing_key, .. } | Self::CapabilityCert { signing_key, .. } => {
                SigningKey::from_bytes(signing_key)
                    .verifying_key()
                    .to_bytes()
            }
            Self::Account { public_key, .. } => public_key.fingerprint_sha256(),
        }
    }

    /// Returns the typed [`AuthPublicKey`] for this client identity.
    #[must_use]
    pub fn auth_public_key(&self) -> AuthPublicKey {
        match self {
            Self::StaticKey { signing_key, .. } | Self::CapabilityCert { signing_key, .. } => {
                AuthPublicKey::Ed25519(
                    SigningKey::from_bytes(signing_key)
                        .verifying_key()
                        .to_bytes(),
                )
            }
            Self::Account { public_key, .. } => public_key.clone(),
        }
    }

    /// Returns a copy requesting strictly narrowed grants (offline attenuation
    /// for [`Self::CapabilityCert`], or explicit narrowed request for static
    /// keys and operator accounts).
    pub fn with_attenuated_grants(
        &self,
        grants: SessionGrants,
        node_public_key: Option<[u8; 32]>,
        expires_at_unix: Option<u64>,
        allowed_transports: Option<TransportMask>,
    ) -> Result<Self, AuthError> {
        grants.validate()?;
        match self {
            Self::StaticKey {
                signing_key,
                requested_grants,
            } => {
                if let Some(existing) = requested_grants {
                    grants.check_subset_of(existing)?;
                }
                Ok(Self::StaticKey {
                    signing_key: *signing_key,
                    requested_grants: Some(grants),
                })
            }
            Self::CapabilityCert {
                signing_key,
                cert,
                attenuations,
            } => {
                let parent_key = SigningKey::from_bytes(signing_key);
                let (parent_exp, parent_transports, parent_node) = match attenuations.last() {
                    Some(last) => (
                        last.payload.expires_at_unix,
                        last.payload.allowed_transports,
                        last.payload
                            .node_public_key
                            .or(cert.payload.node_public_key),
                    ),
                    None => (
                        cert.payload.expires_at_unix,
                        cert.payload.allowed_transports,
                        cert.payload.node_public_key,
                    ),
                };
                let link = cert.attenuate(
                    attenuations,
                    &parent_key,
                    AttenuationPayload {
                        delegate_public_key: parent_key.verifying_key().to_bytes(),
                        node_public_key: node_public_key.or(parent_node),
                        expires_at_unix: expires_at_unix.unwrap_or(parent_exp),
                        grants,
                        allowed_transports: allowed_transports.unwrap_or(parent_transports),
                    },
                )?;
                let mut next_links = attenuations.clone();
                next_links.push(link);
                Ok(Self::CapabilityCert {
                    signing_key: *signing_key,
                    cert: cert.clone(),
                    attenuations: next_links,
                })
            }
            Self::Account {
                username,
                public_key,
                requested_grants,
                signer,
            } => {
                if let Some(existing) = requested_grants {
                    grants.check_subset_of(existing)?;
                }
                Ok(Self::Account {
                    username: username.clone(),
                    public_key: public_key.clone(),
                    requested_grants: Some(grants),
                    signer: Arc::clone(signer),
                })
            }
        }
    }

    /// Builds and signs a [`ClientAuth`] bound to `hello`, `channel_binding`,
    /// and `client_nonce`.
    pub fn build_client_auth(
        &self,
        hello: &ServerHello,
        channel_binding: Option<[u8; 32]>,
        client_nonce: [u8; 32],
    ) -> Result<ClientAuth, AuthError> {
        let credential = match self {
            Self::StaticKey {
                requested_grants, ..
            } => ClientCredential::StaticKey {
                public_key: self.public_key(),
                requested_grants: requested_grants.clone(),
            },
            Self::CapabilityCert {
                cert, attenuations, ..
            } => ClientCredential::CapabilityCert {
                cert: (**cert).clone(),
                attenuations: attenuations.clone(),
            },
            Self::Account {
                username,
                public_key,
                requested_grants,
                ..
            } => ClientCredential::Account {
                username: username.clone(),
                public_key: public_key.clone(),
                requested_grants: requested_grants.clone(),
            },
        };
        let proof_msg = client_auth_proof_message(
            hello.machine_public_key,
            hello.server_nonce,
            client_nonce,
            hello.transport,
            channel_binding,
            &credential,
        )?;
        let proof = match self {
            Self::StaticKey { signing_key, .. } | Self::CapabilityCert { signing_key, .. } => {
                let sig = SigningKey::from_bytes(signing_key).sign(&proof_msg);
                AuthProof::Ed25519(sig.to_bytes())
            }
            Self::Account { signer, .. } => signer(&proof_msg)?,
        };
        Ok(ClientAuth {
            credential,
            channel_binding,
            client_nonce,
            proof,
        })
    }
}

/// Computes the 32-byte challenge passed to `helios:system/machine-identity.sign`
/// under [`MACHINE_IDENTITY_HANDSHAKE_DOMAIN`].
#[must_use]
pub fn compute_handshake_challenge(
    protocol_version: u16,
    transport: TransportKind,
    server_nonce: [u8; 32],
    server_unix_time: u64,
    channel_binding: Option<[u8; 32]>,
    tls_spki_sha256: Option<[u8; 32]>,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(HANDSHAKE_CHALLENGE_DOMAIN);
    hasher.update(protocol_version.to_le_bytes());
    hasher.update([transport.tag()]);
    hasher.update(server_nonce);
    hasher.update(server_unix_time.to_le_bytes());
    match channel_binding {
        Some(binding) => {
            hasher.update([1u8]);
            hasher.update(binding);
        }
        None => {
            hasher.update([0u8]);
            hasher.update([0u8; 32]);
        }
    }
    match tls_spki_sha256 {
        Some(spki) => {
            hasher.update([1u8]);
            hasher.update(spki);
        }
        None => {
            hasher.update([0u8]);
            hasher.update([0u8; 32]);
        }
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Formats the exact domain-separated signing transcript enforced by
/// `helios:system/machine-identity.sign` (`wit/deps/helios-system/machine-identity.wit`).
#[must_use]
pub fn machine_identity_signing_message(domain: &str, challenge: &[u8]) -> Vec<u8> {
    let domain_bytes = domain.as_bytes();
    let mut out = Vec::with_capacity(
        MACHINE_IDENTITY_PREFIX.len() + 4 + domain_bytes.len() + 4 + challenge.len(),
    );
    out.extend_from_slice(MACHINE_IDENTITY_PREFIX);
    out.extend_from_slice(&(domain_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(domain_bytes);
    out.extend_from_slice(&(challenge.len() as u32).to_le_bytes());
    out.extend_from_slice(challenge);
    out
}

/// Signs a handshake challenge locally using a test/simulated machine key in
/// the exact format `helios:system/machine-identity.sign` produces.
#[must_use]
pub fn sign_machine_identity_message(
    machine_key: &SigningKey,
    domain: &str,
    challenge: &[u8],
) -> [u8; 64] {
    let msg = machine_identity_signing_message(domain, challenge);
    machine_key.sign(&msg).to_bytes()
}

/// Signs a handshake challenge locally from a raw 32-byte machine key seed.
#[must_use]
pub fn sign_machine_identity_seed(seed: &[u8; 32], domain: &str, challenge: &[u8]) -> [u8; 64] {
    let key = SigningKey::from_bytes(seed);
    sign_machine_identity_message(&key, domain, challenge)
}

/// Verifies [`ServerHello`] on the client side before sending any credentials.
pub fn verify_server_hello(
    hello: &ServerHello,
    expected_transport: TransportKind,
    expected_node_key: Option<[u8; 32]>,
    channel_binding: Option<[u8; 32]>,
    tls_spki_sha256: Option<[u8; 32]>,
) -> Result<(), AuthError> {
    if hello.protocol_version != AUTH_PROTOCOL_VERSION {
        return Err(AuthError::UnsupportedVersion {
            version: hello.protocol_version,
        });
    }
    if hello.transport != expected_transport {
        return Err(AuthError::TransportMismatch {
            expected: expected_transport,
            actual: hello.transport,
        });
    }
    let expects_tls_binding = expected_transport == TransportKind::TcpTls;
    if hello.tls_binding_required != expects_tls_binding
        || (expects_tls_binding && (channel_binding.is_none() || tls_spki_sha256.is_none()))
    {
        return Err(AuthError::WrongChannelBinding);
    }
    if let Some(expected_key) = expected_node_key
        && hello.machine_public_key != expected_key
    {
        return Err(AuthError::WrongNode);
    }

    let challenge = compute_handshake_challenge(
        hello.protocol_version,
        hello.transport,
        hello.server_nonce,
        hello.server_unix_time,
        channel_binding,
        tls_spki_sha256,
    );
    let transcript =
        machine_identity_signing_message(MACHINE_IDENTITY_HANDSHAKE_DOMAIN, &challenge);
    verify_ed25519(
        hello.machine_public_key,
        &transcript,
        hello.machine_signature,
        "ServerHello.machine_signature",
    )
}

/// Verifies [`ClientAuth`] against `policy` and `host_ceiling` on `inspector-host`.
pub fn verify_client_auth(
    policy: &AuthPolicy,
    host_ceiling: &SessionGrants,
    hello: &ServerHello,
    expected_channel_binding: Option<[u8; 32]>,
    auth: &ClientAuth,
    now_unix: u64,
) -> Result<VerifiedSession, AuthError> {
    verify_client_auth_with_accounts(
        policy,
        &[],
        host_ceiling,
        hello,
        expected_channel_binding,
        auth,
        now_unix,
    )
}

/// Verifies [`ClientAuth`] against `policy`, authorized operator `accounts`,
/// and `host_ceiling` on `inspector-host`.
pub fn verify_client_auth_with_accounts(
    policy: &AuthPolicy,
    accounts: &[AuthorizedAccount],
    host_ceiling: &SessionGrants,
    hello: &ServerHello,
    expected_channel_binding: Option<[u8; 32]>,
    auth: &ClientAuth,
    now_unix: u64,
) -> Result<VerifiedSession, AuthError> {
    if hello.protocol_version != AUTH_PROTOCOL_VERSION {
        return Err(AuthError::UnsupportedVersion {
            version: hello.protocol_version,
        });
    }
    match (
        hello.transport,
        expected_channel_binding,
        auth.channel_binding,
    ) {
        (TransportKind::TcpTls, Some(expected), Some(actual)) if expected == actual => {}
        (TransportKind::TcpTls, _, _) => return Err(AuthError::WrongChannelBinding),
        (TransportKind::Vsock | TransportKind::Serial, None, None) => {}
        (TransportKind::Vsock | TransportKind::Serial, _, _) => {
            return Err(AuthError::WrongChannelBinding);
        }
    }

    let (principal, leaf_key, leaf_public_key, effective_grants) = match &auth.credential {
        ClientCredential::StaticKey {
            public_key,
            requested_grants,
        } => {
            let entry = policy
                .static_keys
                .iter()
                .find(|k| k.public_key == *public_key)
                .ok_or(AuthError::UnknownKey)?;
            if !entry.allowed_transports.contains(hello.transport.as_mask()) {
                return Err(AuthError::WrongTransport {
                    transport: hello.transport,
                });
            }
            let grants = match requested_grants {
                Some(req) => entry.grants.attenuate(req)?,
                None => entry.grants.clone(),
            };
            grants.check_subset_of(host_ceiling)?;
            (
                entry.label.clone(),
                AuthPublicKey::Ed25519(*public_key),
                *public_key,
                grants,
            )
        }
        ClientCredential::CapabilityCert { cert, attenuations } => {
            if attenuations.len() > MAX_ATTENUATION_CHAIN_DEPTH {
                return Err(AuthError::ChainTooDeep {
                    depth: attenuations.len(),
                });
            }
            if cert.payload.version != AUTH_PROTOCOL_VERSION {
                return Err(AuthError::UnsupportedVersion {
                    version: cert.payload.version,
                });
            }
            let ca = policy
                .trusted_cas
                .iter()
                .find(|c| c.public_key == cert.ca_public_key)
                .ok_or(AuthError::UntrustedCa)?;

            // Verify CA signature over domain-separated postcard payload.
            let cert_payload_bytes =
                postcard::to_allocvec(&cert.payload).map_err(|source| AuthError::Encode {
                    context: "CapabilityCertPayload",
                    source,
                })?;
            let mut cert_msg =
                Vec::with_capacity(CAPABILITY_CERT_DOMAIN.len() + cert_payload_bytes.len());
            cert_msg.extend_from_slice(CAPABILITY_CERT_DOMAIN);
            cert_msg.extend_from_slice(&cert_payload_bytes);
            verify_ed25519(
                ca.public_key,
                &cert_msg,
                cert.ca_signature,
                "CapabilityCert.ca_signature",
            )?;

            // Check certificate validity window & CA TTL limit.
            if cert.payload.expires_at_unix < cert.payload.not_before_unix {
                return Err(AuthError::Malformed {
                    detail: "certificate expires_at precedes not_before".to_owned(),
                });
            }
            let ttl = cert.payload.expires_at_unix - cert.payload.not_before_unix;
            if ttl > ca.max_ttl_secs {
                return Err(AuthError::TtlExceeded {
                    ttl,
                    max_ttl: ca.max_ttl_secs,
                });
            }
            if now_unix < cert.payload.not_before_unix {
                return Err(AuthError::NotYetValid {
                    not_before: cert.payload.not_before_unix,
                    now: now_unix,
                });
            }
            if now_unix > cert.payload.expires_at_unix {
                return Err(AuthError::Expired {
                    expires_at: cert.payload.expires_at_unix,
                    now: now_unix,
                });
            }

            // Enforce CA transport and capability ceilings.
            if !cert
                .payload
                .allowed_transports
                .is_subset_of(ca.allowed_transports)
            {
                return Err(AuthError::CapabilityEscalation {
                    dimension: "transports",
                    detail: "certificate transports exceed CA policy".to_owned(),
                });
            }
            cert.payload.grants.check_subset_of(&ca.ceiling)?;

            // Walk offline monotonic attenuation chain.
            let mut current_key = cert.payload.subject_public_key;
            let mut current_node = cert.payload.node_public_key;
            let mut current_expiry = cert.payload.expires_at_unix;
            let mut current_grants = cert.payload.grants.clone();
            let mut current_transports = cert.payload.allowed_transports;
            let mut prev_hash = cert.commitment_hash()?;

            for link in attenuations {
                let link_payload_bytes =
                    postcard::to_allocvec(&link.payload).map_err(|source| AuthError::Encode {
                        context: "AttenuationPayload",
                        source,
                    })?;
                let mut link_msg = Vec::with_capacity(
                    ATTENUATION_LINK_DOMAIN.len() + prev_hash.len() + link_payload_bytes.len(),
                );
                link_msg.extend_from_slice(ATTENUATION_LINK_DOMAIN);
                link_msg.extend_from_slice(&prev_hash);
                link_msg.extend_from_slice(&link_payload_bytes);
                verify_ed25519(
                    current_key,
                    &link_msg,
                    link.signature,
                    "AttenuationLink.signature",
                )?;

                if link.payload.expires_at_unix > current_expiry {
                    return Err(AuthError::CapabilityEscalation {
                        dimension: "expiry",
                        detail: format!(
                            "attenuation link extends expiry {} beyond parent {}",
                            link.payload.expires_at_unix, current_expiry
                        ),
                    });
                }
                if now_unix > link.payload.expires_at_unix {
                    return Err(AuthError::Expired {
                        expires_at: link.payload.expires_at_unix,
                        now: now_unix,
                    });
                }

                match (current_node, link.payload.node_public_key) {
                    (Some(parent_node), Some(child_node)) if parent_node == child_node => {}
                    (Some(_), _) => {
                        return Err(AuthError::CapabilityEscalation {
                            dimension: "node-pin",
                            detail: "attenuation link cannot widen or alter parent node pin"
                                .to_owned(),
                        });
                    }
                    (None, narrowed) => current_node = narrowed,
                }

                if !link
                    .payload
                    .allowed_transports
                    .is_subset_of(current_transports)
                {
                    return Err(AuthError::CapabilityEscalation {
                        dimension: "transports",
                        detail: "attenuation link widens allowed transports".to_owned(),
                    });
                }
                link.payload.grants.check_subset_of(&current_grants)?;

                current_key = link.payload.delegate_public_key;
                current_expiry = link.payload.expires_at_unix;
                current_grants = link.payload.grants.clone();
                current_transports = link.payload.allowed_transports;
                prev_hash = link.commitment_hash()?;
            }

            if let Some(pinned_node) = current_node
                && pinned_node != hello.machine_public_key
            {
                return Err(AuthError::WrongNode);
            }
            if !current_transports.contains(hello.transport.as_mask()) {
                return Err(AuthError::WrongTransport {
                    transport: hello.transport,
                });
            }
            current_grants.check_subset_of(host_ceiling)?;
            (
                cert.payload.principal.clone(),
                AuthPublicKey::Ed25519(current_key),
                current_key,
                current_grants,
            )
        }
        ClientCredential::Account {
            username,
            public_key,
            requested_grants,
        } => {
            let entry = accounts
                .iter()
                .find(|acct| acct.username == *username)
                .ok_or_else(|| AuthError::UnknownAccount {
                    username: username.clone(),
                })?;
            if entry.public_key != *public_key {
                return Err(AuthError::UnknownKey);
            }
            if !entry.allowed_transports.contains(hello.transport.as_mask()) {
                return Err(AuthError::WrongTransport {
                    transport: hello.transport,
                });
            }
            let grants = match requested_grants {
                Some(req) => entry.grants.attenuate(req)?,
                None => entry.grants.clone(),
            };
            grants.check_subset_of(host_ceiling)?;
            (
                entry.username.clone(),
                entry.public_key.clone(),
                entry.public_key.fingerprint_sha256(),
                grants,
            )
        }
    };

    // Finally verify the client's live proof-of-possession signature over the
    // full session transcript (machine key, nonces, transport, channel binding,
    // and credential).
    let proof_msg = client_auth_proof_message(
        hello.machine_public_key,
        hello.server_nonce,
        auth.client_nonce,
        hello.transport,
        auth.channel_binding,
        &auth.credential,
    )?;
    verify_auth_proof(&leaf_key, &proof_msg, &auth.proof, "ClientAuth.proof")?;

    Ok(VerifiedSession {
        principal,
        leaf_public_key,
        granted: effective_grants,
    })
}

/// Computes the domain-separated signing message for an on-screen guest
/// terminal [`ConsoleLoginChallenge`].
pub fn console_login_signing_message(
    challenge: &ConsoleLoginChallenge,
) -> Result<Vec<u8>, AuthError> {
    if challenge.username.is_empty() {
        return Err(AuthError::Malformed {
            detail: "console login challenge username must not be empty".to_owned(),
        });
    }
    let mut hasher = Sha256::new();
    hasher.update(challenge.request_id.to_le_bytes());
    hasher.update((challenge.username.len() as u32).to_le_bytes());
    hasher.update(challenge.username.as_bytes());
    hasher.update(challenge.machine_public_key);
    hasher.update(challenge.challenge_nonce);
    hasher.update(challenge.issued_at_unix.to_le_bytes());
    let digest = hasher.finalize();

    let mut out = Vec::with_capacity(CONSOLE_LOGIN_DOMAIN.len() + 32);
    out.extend_from_slice(CONSOLE_LOGIN_DOMAIN);
    out.extend_from_slice(&digest);
    Ok(out)
}

/// Verifies a [`ConsoleLoginProof`] against `expected_challenge` and the
/// authorized operator `accounts` list.
pub fn verify_console_login(
    accounts: &[AuthorizedAccount],
    expected_challenge: &ConsoleLoginChallenge,
    response: &ConsoleLoginProof,
) -> Result<VerifiedAccountSession, AuthError> {
    if response.request_id != expected_challenge.request_id {
        return Err(AuthError::ChallengeMismatch {
            detail: format!(
                "request_id {} does not match expected {}",
                response.request_id, expected_challenge.request_id
            ),
        });
    }
    if response.username != expected_challenge.username {
        return Err(AuthError::ChallengeMismatch {
            detail: format!(
                "username `{}` does not match expected `{}`",
                response.username, expected_challenge.username
            ),
        });
    }
    let account = accounts
        .iter()
        .find(|acct| acct.username == expected_challenge.username)
        .ok_or_else(|| AuthError::UnknownAccount {
            username: expected_challenge.username.clone(),
        })?;
    account.validate()?;
    if account.public_key != response.public_key {
        return Err(AuthError::UnknownKey);
    }

    let message = console_login_signing_message(expected_challenge)?;
    verify_auth_proof(
        &account.public_key,
        &message,
        &response.proof,
        "ConsoleLoginProof.proof",
    )?;

    Ok(VerifiedAccountSession {
        username: account.username.clone(),
        public_key: account.public_key.clone(),
        grants: account.grants.clone(),
    })
}

/// Builds the exact OpenSSH `PROTOCOL.sshsig` message wrapper signed by
/// `ssh-keygen -Y sign -n <namespace>`:
/// `b"SSHSIG" || string(namespace) || string("") || string(hash_alg) || string(H(message))`.
#[must_use]
pub fn sshsig_signed_wrapper(namespace: &str, hash_alg: SshSigHashAlg, message: &[u8]) -> Vec<u8> {
    let hash_bytes: Vec<u8> = match hash_alg {
        SshSigHashAlg::Sha256 => Sha256::digest(message).to_vec(),
        SshSigHashAlg::Sha512 => Sha512::digest(message).to_vec(),
    };
    let alg_name = hash_alg.as_str().as_bytes();
    let ns_bytes = namespace.as_bytes();
    let mut out =
        Vec::with_capacity(6 + 4 + ns_bytes.len() + 4 + 4 + alg_name.len() + 4 + hash_bytes.len());
    out.extend_from_slice(b"SSHSIG");
    push_ssh_string(&mut out, ns_bytes);
    push_ssh_string(&mut out, b"");
    push_ssh_string(&mut out, alg_name);
    push_ssh_string(&mut out, &hash_bytes);
    out
}

/// Computes the exact 69-byte FIDO2 / OpenSSH `PROTOCOL.u2f` assertion payload
/// signed by a security key:
/// `SHA256(application) || [flags] || counter.to_be_bytes() || clientDataHash`.
#[must_use]
pub fn fido2_assertion_transcript(
    application: &str,
    flags: u8,
    counter: u32,
    mode: Fido2MessageMode,
    message: &[u8],
) -> [u8; 69] {
    let rp_id_hash = Sha256::digest(application.as_bytes());
    let client_data_hash = match mode {
        Fido2MessageMode::Direct => Sha256::digest(message),
        Fido2MessageMode::SshSig { hash_alg } => {
            let wrapper = sshsig_signed_wrapper(FIDO2_SSHSIG_NAMESPACE, hash_alg, message);
            Sha256::digest(&wrapper)
        }
    };
    let mut out = [0u8; 69];
    out[..32].copy_from_slice(&rp_id_hash);
    out[32] = flags;
    out[33..37].copy_from_slice(&counter.to_be_bytes());
    out[37..69].copy_from_slice(&client_data_hash);
    out
}

/// Verifies `proof` against `public_key` over `message`, enforcing FIDO2 `UP`
/// (and optional `UV`) flags when applicable.
pub fn verify_auth_proof(
    public_key: &AuthPublicKey,
    message: &[u8],
    proof: &AuthProof,
    context: &'static str,
) -> Result<(), AuthError> {
    match (public_key, proof) {
        (AuthPublicKey::Ed25519(pk), AuthProof::Ed25519(sig)) => {
            verify_ed25519(*pk, message, *sig, context)
        }
        (AuthPublicKey::P256(pk), AuthProof::P256(sig)) => verify_p256(*pk, message, *sig, context),
        (
            AuthPublicKey::Fido2Ed25519 {
                public_key,
                application,
                require_uv,
            },
            AuthProof::Fido2Ed25519 {
                flags,
                counter,
                signature,
                mode,
            },
        ) => {
            check_fido2_flags(application, *flags, *require_uv)?;
            let transcript =
                fido2_assertion_transcript(application, *flags, *counter, *mode, message);
            verify_ed25519(*public_key, &transcript, *signature, context)
        }
        (
            AuthPublicKey::Fido2P256 {
                public_key,
                application,
                require_uv,
            },
            AuthProof::Fido2P256 {
                flags,
                counter,
                signature,
                mode,
            },
        ) => {
            check_fido2_flags(application, *flags, *require_uv)?;
            let transcript =
                fido2_assertion_transcript(application, *flags, *counter, *mode, message);
            verify_p256(*public_key, &transcript, *signature, context)
        }
        _ => Err(AuthError::InvalidSignature { context }),
    }
}

/// Derives the 33-byte SEC1 compressed NIST P-256 public key for a raw 32-byte
/// secret scalar.
pub fn p256_public_key_sec1(secret_scalar: &[u8; 32]) -> Result<[u8; 33], AuthError> {
    let signing_key =
        P256SigningKey::from_slice(secret_scalar).map_err(|_| AuthError::Malformed {
            detail: "invalid NIST P-256 secret scalar".to_owned(),
        })?;
    let point = signing_key.verifying_key().to_sec1_point(true);
    point
        .as_bytes()
        .try_into()
        .map_err(|_| AuthError::Malformed {
            detail: "compressed NIST P-256 SEC1 point must be 33 bytes".to_owned(),
        })
}

/// Signs `message` with a raw 32-byte NIST P-256 secret scalar using RFC 6979
/// deterministic ECDSA SHA-256, returning fixed-size 64-byte `r || s`.
pub fn sign_p256_scalar(secret_scalar: &[u8; 32], message: &[u8]) -> Result<[u8; 64], AuthError> {
    let signing_key =
        P256SigningKey::from_slice(secret_scalar).map_err(|_| AuthError::Malformed {
            detail: "invalid NIST P-256 secret scalar".to_owned(),
        })?;
    let sig: P256Signature = p256::ecdsa::signature::Signer::sign(&signing_key, message);
    let bytes = sig.to_bytes();
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| AuthError::Malformed {
            detail: "NIST P-256 signature must be 64 bytes".to_owned(),
        })
}

fn push_ssh_string(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn check_fido2_flags(application: &str, flags: u8, require_uv: bool) -> Result<(), AuthError> {
    if application.is_empty() {
        return Err(AuthError::Malformed {
            detail: "FIDO2 application string must not be empty".to_owned(),
        });
    }
    if (flags & FIDO2_FLAG_UP) == 0 {
        return Err(AuthError::UserPresenceRequired);
    }
    if require_uv && (flags & FIDO2_FLAG_UV) == 0 {
        return Err(AuthError::UserVerificationRequired);
    }
    Ok(())
}

fn validate_compressed_p256_sec1(sec1: &[u8; 33]) -> Result<(), AuthError> {
    if sec1[0] != 0x02 && sec1[0] != 0x03 {
        return Err(AuthError::Malformed {
            detail: "NIST P-256 public key must be SEC1 compressed (0x02 or 0x03 prefix)"
                .to_owned(),
        });
    }
    P256VerifyingKey::from_sec1_bytes(sec1).map_err(|_| AuthError::Malformed {
        detail: "invalid NIST P-256 SEC1 public key".to_owned(),
    })?;
    Ok(())
}

fn verify_p256(
    public_key: [u8; 33],
    message: &[u8],
    signature: [u8; 64],
    context: &'static str,
) -> Result<(), AuthError> {
    if public_key[0] != 0x02 && public_key[0] != 0x03 {
        return Err(AuthError::InvalidSignature { context });
    }
    let verifying_key = P256VerifyingKey::from_sec1_bytes(&public_key)
        .map_err(|_| AuthError::InvalidSignature { context })?;
    let sig = P256Signature::from_slice(&signature)
        .map_err(|_| AuthError::InvalidSignature { context })?;
    p256::ecdsa::signature::Verifier::verify(&verifying_key, message, &sig)
        .map_err(|_| AuthError::InvalidSignature { context })
}

fn client_auth_proof_message(
    machine_public_key: [u8; 32],
    server_nonce: [u8; 32],
    client_nonce: [u8; 32],
    transport: TransportKind,
    channel_binding: Option<[u8; 32]>,
    credential: &ClientCredential,
) -> Result<Vec<u8>, AuthError> {
    let cred_bytes = postcard::to_allocvec(credential).map_err(|source| AuthError::Encode {
        context: "ClientCredential",
        source,
    })?;
    let mut hasher = Sha256::new();
    hasher.update(machine_public_key);
    hasher.update(server_nonce);
    hasher.update(client_nonce);
    hasher.update([transport.tag()]);
    match channel_binding {
        Some(binding) => {
            hasher.update([1u8]);
            hasher.update(binding);
        }
        None => {
            hasher.update([0u8]);
            hasher.update([0u8; 32]);
        }
    }
    hasher.update((cred_bytes.len() as u32).to_le_bytes());
    hasher.update(&cred_bytes);
    let digest = hasher.finalize();

    let mut out = Vec::with_capacity(CLIENT_AUTH_PROOF_DOMAIN.len() + 32);
    out.extend_from_slice(CLIENT_AUTH_PROOF_DOMAIN);
    out.extend_from_slice(&digest);
    Ok(out)
}

fn verify_ed25519(
    public_key: [u8; 32],
    message: &[u8],
    signature: [u8; 64],
    context: &'static str,
) -> Result<(), AuthError> {
    let verifying_key = VerifyingKey::from_bytes(&public_key)
        .map_err(|_| AuthError::InvalidSignature { context })?;
    let sig = Signature::from_bytes(&signature);
    verifying_key
        .verify(message, &sig)
        .map_err(|_| AuthError::InvalidSignature { context })
}

/// Writes one `postcard`-encoded auth message framed with [`AUTH_FRAME_MAGIC`].
pub async fn write_auth_message<W, T>(writer: &mut W, message: &T) -> Result<(), AuthError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = postcard::to_allocvec(message).map_err(|source| AuthError::Encode {
        context: "auth frame",
        source,
    })?;
    if payload.len() > MAX_AUTH_FRAME_SIZE {
        return Err(AuthError::Malformed {
            detail: format!(
                "auth frame length {} exceeds max {}",
                payload.len(),
                MAX_AUTH_FRAME_SIZE
            ),
        });
    }
    let len = payload.len() as u32;
    let mut buf = Vec::with_capacity(AUTH_FRAME_MAGIC.len() + 4 + payload.len());
    buf.extend_from_slice(&AUTH_FRAME_MAGIC);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(&payload);
    write_all(writer, &buf).await?;
    flush(writer).await
}

/// Reads one `postcard`-encoded auth message framed with [`AUTH_FRAME_MAGIC`],
/// skipping any interleaved serial console preamble bytes before the magic.
pub async fn read_auth_message<R, T>(reader: &mut R) -> Result<T, AuthError>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    #[cfg(feature = "host")]
    {
        read_auth_message_with_console(reader, None).await
    }
    #[cfg(not(feature = "host"))]
    {
        read_auth_message_inner(reader).await
    }
}

/// Reads one `postcard`-encoded auth message framed with [`AUTH_FRAME_MAGIC`]
/// while forwarding any interleaved guest serial console lines before the
/// magic to `console_sink` and checking them for guest panics.
#[cfg(feature = "host")]
pub async fn read_auth_message_with_console<R, T>(
    reader: &mut R,
    console_sink: Option<&crate::wire::ConsoleLineSink>,
) -> Result<T, AuthError>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut matched = 0usize;
    let mut skipped = 0usize;
    let mut stray = Vec::new();
    let mut console = crate::wire::GuestConsole::default();
    let echo = console_sink.is_some();
    loop {
        let mut byte = [0u8; 1];
        let n = std::future::poll_fn(|cx| Pin::new(&mut *reader).poll_read(cx, &mut byte))
            .await
            .map_err(|source| AuthError::Io {
                operation: "sync auth frame magic",
                source,
            })?;
        if n == 0 {
            if matched != 0 {
                stray.extend_from_slice(&AUTH_FRAME_MAGIC[..matched]);
            }
            crate::wire::flush_stray_bytes(&mut stray, &mut console, echo, console_sink).map_err(
                |source| AuthError::Io {
                    operation: "sync auth frame magic",
                    source,
                },
            )?;
            return Err(AuthError::UnexpectedEof);
        }
        if byte[0] == AUTH_FRAME_MAGIC[matched] {
            matched += 1;
            if matched == AUTH_FRAME_MAGIC.len() {
                crate::wire::flush_stray_bytes(&mut stray, &mut console, echo, console_sink)
                    .map_err(|source| AuthError::Io {
                        operation: "sync auth frame magic",
                        source,
                    })?;
                break;
            }
        } else {
            if matched != 0 {
                stray.extend_from_slice(&AUTH_FRAME_MAGIC[..matched]);
                skipped += matched;
            }
            if byte[0] == AUTH_FRAME_MAGIC[0] {
                matched = 1;
            } else {
                stray.push(byte[0]);
                skipped += 1;
                matched = 0;
            }
            crate::wire::flush_stray_bytes_on_newline(&mut stray, &mut console, echo, console_sink)
                .map_err(|source| AuthError::Io {
                    operation: "sync auth frame magic",
                    source,
                })?;
            if stray.len() > crate::wire::MAX_CONSOLE_LINE_BYTES {
                return Err(AuthError::Malformed {
                    detail: format!(
                        "interleaved console line exceeds max {} bytes waiting for auth frame",
                        crate::wire::MAX_CONSOLE_LINE_BYTES
                    ),
                });
            }
            if skipped > MAX_SERIAL_PREAMBLE_BYTES {
                return Err(AuthError::Malformed {
                    detail: "exceeded maximum skipped preamble bytes waiting for auth frame"
                        .to_owned(),
                });
            }
        }
    }

    read_auth_payload(reader).await
}

#[cfg(not(feature = "host"))]
async fn read_auth_message_inner<R, T>(reader: &mut R) -> Result<T, AuthError>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut matched = 0usize;
    let mut skipped = 0usize;
    loop {
        let mut byte = [0u8; 1];
        let n = std::future::poll_fn(|cx| Pin::new(&mut *reader).poll_read(cx, &mut byte))
            .await
            .map_err(|source| AuthError::Io {
                operation: "sync auth frame magic",
                source,
            })?;
        if n == 0 {
            return Err(AuthError::UnexpectedEof);
        }
        if byte[0] == AUTH_FRAME_MAGIC[matched] {
            matched += 1;
            if matched == AUTH_FRAME_MAGIC.len() {
                break;
            }
        } else {
            skipped += matched;
            if byte[0] == AUTH_FRAME_MAGIC[0] {
                matched = 1;
            } else {
                skipped += 1;
                matched = 0;
            }
            if skipped > MAX_SERIAL_PREAMBLE_BYTES {
                return Err(AuthError::Malformed {
                    detail: "exceeded maximum skipped preamble bytes waiting for auth frame"
                        .to_owned(),
                });
            }
        }
    }

    read_auth_payload(reader).await
}

async fn read_auth_payload<R, T>(reader: &mut R) -> Result<T, AuthError>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_bytes = [0u8; 4];
    read_exact(reader, &mut len_bytes).await?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    if len > MAX_AUTH_FRAME_SIZE {
        return Err(AuthError::Malformed {
            detail: format!("auth frame length {len} exceeds max {MAX_AUTH_FRAME_SIZE}"),
        });
    }
    let mut payload = vec![0u8; len];
    read_exact(reader, &mut payload).await?;
    postcard::from_bytes(&payload).map_err(|source| AuthError::Decode {
        context: "auth frame",
        source,
    })
}

/// Runs the client side of the unified inspector authentication handshake over
/// any `AsyncRead + AsyncWrite` stream (`tcp+tls`, `vsock`, or `serial`).
pub async fn client_handshake<R, W>(
    read: &mut R,
    write: &mut W,
    transport: TransportKind,
    identity: &ClientIdentity,
    expected_node_key: Option<[u8; 32]>,
    channel_binding: Option<[u8; 32]>,
    tls_spki_sha256: Option<[u8; 32]>,
) -> Result<(ServerHello, SessionGrants, u64), AuthError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    #[cfg(feature = "host")]
    {
        client_handshake_with_console(
            read,
            write,
            transport,
            identity,
            expected_node_key,
            channel_binding,
            tls_spki_sha256,
            None,
        )
        .await
    }
    #[cfg(not(feature = "host"))]
    {
        write_auth_message(
            write,
            &ClientHello {
                protocol_version: AUTH_PROTOCOL_VERSION,
            },
        )
        .await?;

        let hello: ServerHello = read_auth_message(read).await?;
        verify_server_hello(
            &hello,
            transport,
            expected_node_key,
            channel_binding,
            tls_spki_sha256,
        )?;

        let client_nonce = random_32()?;
        let client_auth = identity.build_client_auth(&hello, channel_binding, client_nonce)?;
        write_auth_message(write, &client_auth).await?;

        let result: ServerAuthResult = read_auth_message(read).await?;
        match result {
            ServerAuthResult::Accepted {
                granted,
                session_id,
            } => Ok((hello, granted, session_id)),
            ServerAuthResult::Rejected { code, detail } => {
                Err(AuthError::Rejected { code, detail })
            }
        }
    }
}

/// Runs the client side of the unified inspector authentication handshake while
/// forwarding any interleaved guest serial console lines to `console_sink`.
#[cfg(feature = "host")]
#[expect(
    clippy::too_many_arguments,
    reason = "handshake takes explicit transport, identity, pinning, TLS binding, and console sink inputs"
)]
pub async fn client_handshake_with_console<R, W>(
    read: &mut R,
    write: &mut W,
    transport: TransportKind,
    identity: &ClientIdentity,
    expected_node_key: Option<[u8; 32]>,
    channel_binding: Option<[u8; 32]>,
    tls_spki_sha256: Option<[u8; 32]>,
    console_sink: Option<&crate::wire::ConsoleLineSink>,
) -> Result<(ServerHello, SessionGrants, u64), AuthError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    write_auth_message(
        write,
        &ClientHello {
            protocol_version: AUTH_PROTOCOL_VERSION,
        },
    )
    .await?;

    let hello: ServerHello = read_auth_message_with_console(read, console_sink).await?;
    verify_server_hello(
        &hello,
        transport,
        expected_node_key,
        channel_binding,
        tls_spki_sha256,
    )?;

    let client_nonce = random_32()?;
    let client_auth = identity.build_client_auth(&hello, channel_binding, client_nonce)?;
    write_auth_message(write, &client_auth).await?;

    let result: ServerAuthResult = read_auth_message_with_console(read, console_sink).await?;
    match result {
        ServerAuthResult::Accepted {
            granted,
            session_id,
        } => Ok((hello, granted, session_id)),
        ServerAuthResult::Rejected { code, detail } => Err(AuthError::Rejected { code, detail }),
    }
}

/// Runs the server side of the unified inspector authentication handshake for
/// `vsock` and `serial` transports (and unit tests).
#[expect(
    clippy::too_many_arguments,
    reason = "handshake takes explicit transport, policy, ceiling, identity, clock, and binding inputs with zero global state"
)]
pub async fn server_handshake<R, W, F>(
    read: &mut R,
    write: &mut W,
    transport: TransportKind,
    policy: &AuthPolicy,
    host_ceiling: &SessionGrants,
    machine_public_key: [u8; 32],
    now_unix: u64,
    session_id: u64,
    channel_binding: Option<[u8; 32]>,
    tls_spki_sha256: Option<[u8; 32]>,
    sign_challenge: F,
) -> Result<VerifiedSession, AuthError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnOnce(&[u8; 32]) -> Result<[u8; 64], AuthError>,
{
    server_handshake_with_accounts(
        read,
        write,
        transport,
        policy,
        &[],
        host_ceiling,
        machine_public_key,
        now_unix,
        session_id,
        channel_binding,
        tls_spki_sha256,
        sign_challenge,
    )
    .await
}

/// Runs the server side of the unified inspector authentication handshake with
/// both [`AuthPolicy`] and authorized operator [`AuthorizedAccount`]s.
#[expect(
    clippy::too_many_arguments,
    reason = "handshake takes explicit transport, policy, accounts, ceiling, identity, clock, and binding inputs with zero global state"
)]
pub async fn server_handshake_with_accounts<R, W, F>(
    read: &mut R,
    write: &mut W,
    transport: TransportKind,
    policy: &AuthPolicy,
    accounts: &[AuthorizedAccount],
    host_ceiling: &SessionGrants,
    machine_public_key: [u8; 32],
    now_unix: u64,
    session_id: u64,
    channel_binding: Option<[u8; 32]>,
    tls_spki_sha256: Option<[u8; 32]>,
    sign_challenge: F,
) -> Result<VerifiedSession, AuthError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnOnce(&[u8; 32]) -> Result<[u8; 64], AuthError>,
{
    let client_hello: ClientHello = read_auth_message(read).await?;
    if client_hello.protocol_version != AUTH_PROTOCOL_VERSION {
        return Err(AuthError::UnsupportedVersion {
            version: client_hello.protocol_version,
        });
    }

    let server_nonce = random_32()?;
    let challenge = compute_handshake_challenge(
        AUTH_PROTOCOL_VERSION,
        transport,
        server_nonce,
        now_unix,
        channel_binding,
        tls_spki_sha256,
    );
    let machine_signature = sign_challenge(&challenge)?;
    let hello = ServerHello {
        protocol_version: AUTH_PROTOCOL_VERSION,
        transport,
        machine_public_key,
        server_nonce,
        server_unix_time: now_unix,
        tls_binding_required: transport == TransportKind::TcpTls,
        machine_signature,
    };
    write_auth_message(write, &hello).await?;

    let client_auth: ClientAuth = read_auth_message(read).await?;
    match verify_client_auth_with_accounts(
        policy,
        accounts,
        host_ceiling,
        &hello,
        channel_binding,
        &client_auth,
        now_unix,
    ) {
        Ok(verified) => {
            write_auth_message(
                write,
                &ServerAuthResult::Accepted {
                    granted: verified.granted.clone(),
                    session_id,
                },
            )
            .await?;
            Ok(verified)
        }
        Err(err) => {
            let _ = write_auth_message(
                write,
                &ServerAuthResult::Rejected {
                    code: err.reject_code(),
                    detail: err.to_string(),
                },
            )
            .await;
            Err(err)
        }
    }
}

/// Generates 32 cryptographically random bytes via `getrandom` (works on both
/// host OS and `wasm32-wasip3` `wasi:random`).
pub fn random_32() -> Result<[u8; 32], AuthError> {
    let mut out = [0u8; 32];
    getrandom::fill(&mut out).map_err(|err| AuthError::Io {
        operation: "getrandom",
        source: io::Error::other(err.to_string()),
    })?;
    Ok(out)
}

/// Normalizes an absolute slash-delimited path, rejecting relative paths and
/// `..` parent traversal.
#[must_use]
pub fn normalize_abs_path(raw: &str) -> Option<String> {
    if !raw.starts_with('/') {
        return None;
    }
    let mut segments = Vec::new();
    for part in raw.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        segments.push(part);
    }
    if segments.is_empty() {
        Some("/".to_owned())
    } else {
        Some(format!("/{}", segments.join("/")))
    }
}

/// Returns `true` iff normalized `parent` covers normalized `child` on a strict
/// `/` path-segment boundary.
#[must_use]
pub fn path_is_prefix(parent: &str, child: &str) -> bool {
    if parent == "/" {
        return child.starts_with('/');
    }
    if child == parent {
        return true;
    }
    child
        .strip_prefix(parent)
        .is_some_and(|rest| rest.starts_with('/'))
}

async fn write_all<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut bytes: &[u8],
) -> Result<(), AuthError> {
    while !bytes.is_empty() {
        let written = std::future::poll_fn(|cx| Pin::new(&mut *writer).poll_write(cx, bytes))
            .await
            .map_err(|source| AuthError::Io {
                operation: "write auth frame",
                source,
            })?;
        if written == 0 {
            return Err(AuthError::Io {
                operation: "write auth frame",
                source: io::Error::new(io::ErrorKind::WriteZero, "zero-byte write"),
            });
        }
        bytes = &bytes[written..];
    }
    Ok(())
}

async fn flush<W: AsyncWrite + Unpin>(writer: &mut W) -> Result<(), AuthError> {
    std::future::poll_fn(|cx| Pin::new(&mut *writer).poll_flush(cx))
        .await
        .map_err(|source| AuthError::Io {
            operation: "flush auth frame",
            source,
        })
}

async fn read_exact<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut buf: &mut [u8],
) -> Result<(), AuthError> {
    while !buf.is_empty() {
        let read = std::future::poll_fn(|cx| Pin::new(&mut *reader).poll_read(cx, buf))
            .await
            .map_err(|source| AuthError::Io {
                operation: "read auth frame",
                source,
            })?;
        if read == 0 {
            return Err(AuthError::UnexpectedEof);
        }
        let (_, rest) = buf.split_at_mut(read);
        buf = rest;
    }
    Ok(())
}

mod serde_bytes_33 {
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(bytes: &[u8; 33], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 33], D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = [u8; 33];

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a 33-byte SEC1 compressed NIST P-256 public key")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = [0u8; 33];
                for (idx, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(idx, &self))?;
                }
                Ok(out)
            }
        }

        deserializer.deserialize_bytes(Visitor)
    }
}

mod serde_bytes_64 {
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 64], D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = [u8; 64];

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a 64-byte cryptographic signature")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = [0u8; 64];
                for (idx, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(idx, &self))?;
                }
                Ok(out)
            }
        }

        deserializer.deserialize_bytes(Visitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key(seed_byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed_byte; 32])
    }

    fn make_hello(
        machine_key: &SigningKey,
        transport: TransportKind,
        channel_binding: Option<[u8; 32]>,
        tls_spki_sha256: Option<[u8; 32]>,
        now_unix: u64,
    ) -> ServerHello {
        let server_nonce = [0x42; 32];
        let challenge = compute_handshake_challenge(
            AUTH_PROTOCOL_VERSION,
            transport,
            server_nonce,
            now_unix,
            channel_binding,
            tls_spki_sha256,
        );
        let machine_signature = sign_machine_identity_message(
            machine_key,
            MACHINE_IDENTITY_HANDSHAKE_DOMAIN,
            &challenge,
        );
        ServerHello {
            protocol_version: AUTH_PROTOCOL_VERSION,
            transport,
            machine_public_key: machine_key.verifying_key().to_bytes(),
            server_nonce,
            server_unix_time: now_unix,
            tls_binding_required: transport == TransportKind::TcpTls,
            machine_signature,
        }
    }

    #[test]
    fn static_key_policy_authenticates_and_enforces_attenuation_across_all_transports() {
        let machine = test_key(1);
        let client_seed = [2u8; 32];
        let client_pub = SigningKey::from_bytes(&client_seed)
            .verifying_key()
            .to_bytes();
        let ceiling = SessionGrants {
            directories: vec![DirectoryRule::new(
                "/tmp",
                "/tmp",
                DirectoryRightsMask::READ.union(DirectoryRightsMask::WRITE),
            )],
            inspect_read: Some(ScopeRule::Subtree("/core".to_owned())),
            process: ProcessRightsMask::EXEC,
            ..SessionGrants::empty()
        };
        let policy = AuthPolicy {
            version: AUTH_PROTOCOL_VERSION,
            static_keys: vec![AuthorizedStaticKey {
                label: "ops-dev".to_owned(),
                public_key: client_pub,
                grants: ceiling.clone(),
                allowed_transports: TransportMask::ALL,
            }],
            trusted_cas: Vec::new(),
        };

        for transport in [
            TransportKind::TcpTls,
            TransportKind::Vsock,
            TransportKind::Serial,
        ] {
            let binding = (transport == TransportKind::TcpTls).then_some([0xaa; 32]);
            let spki = (transport == TransportKind::TcpTls).then_some([0xbb; 32]);
            let hello = make_hello(&machine, transport, binding, spki, 1_700_000_000);
            verify_server_hello(
                &hello,
                transport,
                Some(machine.verifying_key().to_bytes()),
                binding,
                spki,
            )
            .expect("valid ServerHello must verify");

            // Narrowed request succeeds.
            let narrowed = SessionGrants {
                directories: vec![DirectoryRule::new(
                    "/tmp/work",
                    "/tmp/work",
                    DirectoryRightsMask::READ,
                )],
                inspect_read: Some(ScopeRule::Subtree("/core/http".to_owned())),
                ..SessionGrants::empty()
            };
            let identity =
                ClientIdentity::from_static_seed_with_grants(client_seed, narrowed.clone());
            let auth = identity
                .build_client_auth(&hello, binding, [0x99; 32])
                .expect("build auth");
            let verified = verify_client_auth(
                &policy,
                &SessionGrants::full_worker_ceiling(),
                &hello,
                binding,
                &auth,
                1_700_000_000,
            )
            .expect("narrowed static key must authenticate");
            assert_eq!(verified.principal, "ops-dev");
            assert_eq!(verified.granted, narrowed);

            // Escalating directory to sibling `/tmp-other` or right `EXECUTE` fails.
            let escalated = SessionGrants {
                directories: vec![DirectoryRule::new(
                    "/tmp-other",
                    "/tmp-other",
                    DirectoryRightsMask::READ,
                )],
                ..SessionGrants::empty()
            };
            let bad_id = ClientIdentity::from_static_seed_with_grants(client_seed, escalated);
            let bad_auth = bad_id
                .build_client_auth(&hello, binding, [0x98; 32])
                .expect("build escalated auth");
            let err = verify_client_auth(
                &policy,
                &SessionGrants::full_worker_ceiling(),
                &hello,
                binding,
                &bad_auth,
                1_700_000_000,
            )
            .expect_err("escalated directory must be rejected");
            assert!(matches!(err, AuthError::CapabilityEscalation { .. }));
        }
    }

    #[test]
    fn capability_cert_supports_offline_monotonic_attenuation_and_rejects_forged_expired_escalated_wrong_node_and_wrong_binding()
     {
        let machine = test_key(10);
        let other_machine = test_key(11);
        let ca = test_key(20);
        let user = test_key(30);
        let delegate = test_key(31);
        let attacker = test_key(40);
        let now = 1_700_000_500;

        let policy = AuthPolicy {
            version: AUTH_PROTOCOL_VERSION,
            static_keys: Vec::new(),
            trusted_cas: vec![TrustedAuthorityCa {
                label: "corp-ca".to_owned(),
                public_key: ca.verifying_key().to_bytes(),
                ceiling: SessionGrants::full_worker_ceiling(),
                max_ttl_secs: 3600,
                allowed_transports: TransportMask::ALL,
            }],
        };

        let cert = CapabilityCert::issue(
            &ca,
            CapabilityCertPayload {
                version: AUTH_PROTOCOL_VERSION,
                principal: "alice@helios.local".to_owned(),
                subject_public_key: user.verifying_key().to_bytes(),
                node_public_key: None,
                not_before_unix: now - 60,
                expires_at_unix: now + 600,
                grants: SessionGrants {
                    directories: vec![DirectoryRule::new(
                        "/var",
                        "/var",
                        DirectoryRightsMask::READ.union(DirectoryRightsMask::WRITE),
                    )],
                    inspect_read: Some(ScopeRule::Subtree("/core".to_owned())),
                    virtualize: true,
                    mount: MountRightsMask::MOUNT,
                    component_control: Some(ScopeRule::Subtree("/core".to_owned())),
                    ..SessionGrants::empty()
                },
                allowed_transports: TransportMask::TCP_TLS.union(TransportMask::VSOCK),
            },
        )
        .expect("issue cert");

        // Offline monotonic attenuation to a delegate key pinned to `machine` and `TcpTls`.
        let link = cert
            .attenuate(
                &[],
                &user,
                AttenuationPayload {
                    delegate_public_key: delegate.verifying_key().to_bytes(),
                    node_public_key: Some(machine.verifying_key().to_bytes()),
                    expires_at_unix: now + 300,
                    grants: SessionGrants {
                        directories: vec![DirectoryRule::new(
                            "/var/log",
                            "/var/log",
                            DirectoryRightsMask::READ,
                        )],
                        inspect_read: Some(ScopeRule::Subtree("/core/http".to_owned())),
                        ..SessionGrants::empty()
                    },
                    allowed_transports: TransportMask::TCP_TLS,
                },
            )
            .expect("attenuate cert");

        let binding = Some([0x77; 32]);
        let spki = Some([0x88; 32]);
        let hello = make_hello(&machine, TransportKind::TcpTls, binding, spki, now);

        let delegated_identity = ClientIdentity::from_capability_cert(
            delegate.to_bytes(),
            cert.clone(),
            vec![link.clone()],
        );
        let auth = delegated_identity
            .build_client_auth(&hello, binding, [0x11; 32])
            .expect("build delegated auth");
        let verified = verify_client_auth(
            &policy,
            &SessionGrants::full_worker_ceiling(),
            &hello,
            binding,
            &auth,
            now,
        )
        .expect("valid attenuated cert must authenticate");
        assert_eq!(verified.principal, "alice@helios.local");
        assert_eq!(
            verified.leaf_public_key,
            delegate.verifying_key().to_bytes()
        );
        assert!(!verified.granted.virtualize);
        assert_eq!(
            verified.granted.inspect_read,
            Some(ScopeRule::Subtree("/core/http".to_owned()))
        );

        // 1. Wrong RFC 8446 channel binding must be rejected.
        let wrong_binding_err = verify_client_auth(
            &policy,
            &SessionGrants::full_worker_ceiling(),
            &hello,
            Some([0x55; 32]),
            &auth,
            now,
        )
        .expect_err("wrong channel binding must fail");
        assert!(matches!(wrong_binding_err, AuthError::WrongChannelBinding));

        // 2. Expired credential must be rejected.
        let expired_err = verify_client_auth(
            &policy,
            &SessionGrants::full_worker_ceiling(),
            &hello,
            binding,
            &auth,
            now + 301,
        )
        .expect_err("expired link must fail");
        assert!(matches!(expired_err, AuthError::Expired { .. }));

        // 3. Wrong node (different MachineIdentity) must be rejected.
        let other_hello = make_hello(&other_machine, TransportKind::TcpTls, binding, spki, now);
        let other_auth = delegated_identity
            .build_client_auth(&other_hello, binding, [0x12; 32])
            .expect("build auth for wrong node");
        let wrong_node_err = verify_client_auth(
            &policy,
            &SessionGrants::full_worker_ceiling(),
            &other_hello,
            binding,
            &other_auth,
            now,
        )
        .expect_err("wrong node pin must fail");
        assert!(matches!(wrong_node_err, AuthError::WrongNode));

        // 4. Forged CA signature must be rejected.
        let mut forged_cert = cert.clone();
        forged_cert.ca_signature[0] ^= 0xff;
        let forged_id =
            ClientIdentity::from_capability_cert(user.to_bytes(), forged_cert, Vec::new());
        let forged_auth = forged_id
            .build_client_auth(&hello, binding, [0x13; 32])
            .expect("build forged auth");
        let forged_err = verify_client_auth(
            &policy,
            &SessionGrants::full_worker_ceiling(),
            &hello,
            binding,
            &forged_auth,
            now,
        )
        .expect_err("forged CA signature must fail");
        assert!(matches!(forged_err, AuthError::InvalidSignature { .. }));

        // 5. Escalation in attenuation link (trying to re-enable `machine_control` or widen scope) must be rejected.
        let escalated_link = cert
            .attenuate(
                &[],
                &user,
                AttenuationPayload {
                    delegate_public_key: delegate.verifying_key().to_bytes(),
                    node_public_key: None,
                    expires_at_unix: now + 300,
                    grants: SessionGrants {
                        inspect_read: Some(ScopeRule::Machine),
                        ..SessionGrants::empty()
                    },
                    allowed_transports: TransportMask::TCP_TLS,
                },
            )
            .expect("sign escalated link");
        let esc_id = ClientIdentity::from_capability_cert(
            delegate.to_bytes(),
            cert.clone(),
            vec![escalated_link],
        );
        let esc_auth = esc_id
            .build_client_auth(&hello, binding, [0x14; 32])
            .expect("build escalated link auth");
        let esc_err = verify_client_auth(
            &policy,
            &SessionGrants::full_worker_ceiling(),
            &hello,
            binding,
            &esc_auth,
            now,
        )
        .expect_err("escalated attenuation link must fail");
        assert!(matches!(esc_err, AuthError::CapabilityEscalation { .. }));

        // 6. Wrong leaf proof key (attacker signs ClientAuth without holding delegate key) must be rejected.
        let stolen_id = ClientIdentity::from_capability_cert(attacker.to_bytes(), cert, vec![link]);
        let stolen_auth = stolen_id
            .build_client_auth(&hello, binding, [0x15; 32])
            .expect("build attacker auth");
        let stolen_err = verify_client_auth(
            &policy,
            &SessionGrants::full_worker_ceiling(),
            &hello,
            binding,
            &stolen_auth,
            now,
        )
        .expect_err("wrong leaf signing key must fail");
        assert!(matches!(stolen_err, AuthError::InvalidSignature { .. }));
    }

    #[test]
    fn multi_algorithm_console_login_verifies_ed25519_p256_and_fido2_and_rejects_bad_flags_or_context()
     {
        let machine = test_key(50);
        let machine_pub = machine.verifying_key().to_bytes();
        let challenge = ConsoleLoginChallenge {
            request_id: 7,
            username: "lexo".to_owned(),
            machine_public_key: machine_pub,
            challenge_nonce: [0x5a; 32],
            issued_at_unix: 1_700_001_000,
        };
        let msg = console_login_signing_message(&challenge).expect("console login message");
        let grants = SessionGrants {
            inspect_read: Some(ScopeRule::Subtree("/core".to_owned())),
            ..SessionGrants::empty()
        };

        // 1. Ed25519 account.
        let ed_key = test_key(51);
        let ed_pub = AuthPublicKey::Ed25519(ed_key.verifying_key().to_bytes());
        let ed_account = AuthorizedAccount {
            username: "lexo".to_owned(),
            public_key: ed_pub.clone(),
            grants: grants.clone(),
            allowed_transports: TransportMask::ALL,
        };
        let ed_proof = ConsoleLoginProof {
            request_id: challenge.request_id,
            username: challenge.username.clone(),
            public_key: ed_pub.clone(),
            proof: AuthProof::Ed25519(ed_key.sign(&msg).to_bytes()),
        };
        let verified = verify_console_login(&[ed_account], &challenge, &ed_proof)
            .expect("valid Ed25519 console login must verify");
        assert_eq!(verified.username, "lexo");
        assert_eq!(verified.grants, grants);

        // 2. P-256 Touch ID account.
        let p256_scalar = [0x17u8; 32];
        let p256_pub_bytes = p256_public_key_sec1(&p256_scalar).expect("derive p256 sec1");
        let p256_pub = AuthPublicKey::P256(p256_pub_bytes);
        let p256_account = AuthorizedAccount {
            username: "lexo".to_owned(),
            public_key: p256_pub.clone(),
            grants: grants.clone(),
            allowed_transports: TransportMask::ALL,
        };
        let p256_sig = sign_p256_scalar(&p256_scalar, &msg).expect("sign p256");
        let p256_proof = ConsoleLoginProof {
            request_id: challenge.request_id,
            username: challenge.username.clone(),
            public_key: p256_pub.clone(),
            proof: AuthProof::P256(p256_sig),
        };
        verify_console_login(std::slice::from_ref(&p256_account), &challenge, &p256_proof)
            .expect("valid P-256 console login must verify");

        // Wrong machine public key, wrong nonce, wrong username, wrong request_id must fail.
        let mut wrong_machine = challenge.clone();
        wrong_machine.machine_public_key[0] ^= 0xff;
        assert!(matches!(
            verify_console_login(
                std::slice::from_ref(&p256_account),
                &wrong_machine,
                &p256_proof
            ),
            Err(AuthError::InvalidSignature { .. })
        ));

        let mut wrong_nonce = challenge.clone();
        wrong_nonce.challenge_nonce[0] ^= 0x01;
        assert!(matches!(
            verify_console_login(
                std::slice::from_ref(&p256_account),
                &wrong_nonce,
                &p256_proof
            ),
            Err(AuthError::InvalidSignature { .. })
        ));

        let mut wrong_user = p256_proof.clone();
        wrong_user.username = "mallory".to_owned();
        assert!(matches!(
            verify_console_login(std::slice::from_ref(&p256_account), &challenge, &wrong_user),
            Err(AuthError::ChallengeMismatch { .. })
        ));

        let mut wrong_req = p256_proof.clone();
        wrong_req.request_id = 999;
        assert!(matches!(
            verify_console_login(std::slice::from_ref(&p256_account), &challenge, &wrong_req),
            Err(AuthError::ChallengeMismatch { .. })
        ));

        // 3. FIDO2 Ed25519 (OpenSSH SSHSIG SHA-512) with UP + UV enforcement.
        let fido_ed_key = test_key(52);
        let fido_ed_pub = AuthPublicKey::Fido2Ed25519 {
            public_key: fido_ed_key.verifying_key().to_bytes(),
            application: DEFAULT_FIDO2_APPLICATION.to_owned(),
            require_uv: true,
        };
        let fido_ed_account = AuthorizedAccount {
            username: "lexo".to_owned(),
            public_key: fido_ed_pub.clone(),
            grants: grants.clone(),
            allowed_transports: TransportMask::ALL,
        };
        let mode = Fido2MessageMode::SshSig {
            hash_alg: SshSigHashAlg::Sha512,
        };
        let flags_up_uv = FIDO2_FLAG_UP | FIDO2_FLAG_UV;
        let counter = 42u32;
        let transcript =
            fido2_assertion_transcript(DEFAULT_FIDO2_APPLICATION, flags_up_uv, counter, mode, &msg);
        let fido_ed_proof = ConsoleLoginProof {
            request_id: challenge.request_id,
            username: challenge.username.clone(),
            public_key: fido_ed_pub.clone(),
            proof: AuthProof::Fido2Ed25519 {
                flags: flags_up_uv,
                counter,
                signature: fido_ed_key.sign(&transcript).to_bytes(),
                mode,
            },
        };
        verify_console_login(
            std::slice::from_ref(&fido_ed_account),
            &challenge,
            &fido_ed_proof,
        )
        .expect("valid FIDO2 Ed25519 SSHSIG proof must verify");

        // Missing UP bit must fail with UserPresenceRequired.
        let no_up_transcript = fido2_assertion_transcript(
            DEFAULT_FIDO2_APPLICATION,
            FIDO2_FLAG_UV,
            counter,
            mode,
            &msg,
        );
        let no_up_proof = ConsoleLoginProof {
            proof: AuthProof::Fido2Ed25519 {
                flags: FIDO2_FLAG_UV,
                counter,
                signature: fido_ed_key.sign(&no_up_transcript).to_bytes(),
                mode,
            },
            ..fido_ed_proof.clone()
        };
        assert!(matches!(
            verify_console_login(
                std::slice::from_ref(&fido_ed_account),
                &challenge,
                &no_up_proof
            ),
            Err(AuthError::UserPresenceRequired)
        ));

        // Missing UV bit when require_uv == true must fail with UserVerificationRequired.
        let no_uv_transcript = fido2_assertion_transcript(
            DEFAULT_FIDO2_APPLICATION,
            FIDO2_FLAG_UP,
            counter,
            mode,
            &msg,
        );
        let no_uv_proof = ConsoleLoginProof {
            proof: AuthProof::Fido2Ed25519 {
                flags: FIDO2_FLAG_UP,
                counter,
                signature: fido_ed_key.sign(&no_uv_transcript).to_bytes(),
                mode,
            },
            ..fido_ed_proof.clone()
        };
        assert!(matches!(
            verify_console_login(
                std::slice::from_ref(&fido_ed_account),
                &challenge,
                &no_uv_proof
            ),
            Err(AuthError::UserVerificationRequired)
        ));

        // Wrong application (rpIdHash) must fail signature verification.
        let wrong_app_transcript =
            fido2_assertion_transcript("ssh:other-app", flags_up_uv, counter, mode, &msg);
        let wrong_app_proof = ConsoleLoginProof {
            proof: AuthProof::Fido2Ed25519 {
                flags: flags_up_uv,
                counter,
                signature: fido_ed_key.sign(&wrong_app_transcript).to_bytes(),
                mode,
            },
            ..fido_ed_proof
        };
        assert!(matches!(
            verify_console_login(
                std::slice::from_ref(&fido_ed_account),
                &challenge,
                &wrong_app_proof
            ),
            Err(AuthError::InvalidSignature { .. })
        ));

        // 4. FIDO2 P-256 (Direct + SSHSIG SHA-256) with AccountPolicy postcard round-trip.
        let fido_p256_scalar = [0x29u8; 32];
        let fido_p256_pub = AuthPublicKey::Fido2P256 {
            public_key: p256_public_key_sec1(&fido_p256_scalar).expect("fido p256 sec1"),
            application: DEFAULT_FIDO2_APPLICATION.to_owned(),
            require_uv: false,
        };
        let policy = AccountPolicy::single_account(AuthorizedAccount {
            username: "lexo".to_owned(),
            public_key: fido_p256_pub.clone(),
            grants: grants.clone(),
            allowed_transports: TransportMask::ALL,
        });
        let encoded_policy = policy.encode_postcard().expect("encode AccountPolicy");
        let decoded_policy =
            AccountPolicy::decode_postcard(&encoded_policy).expect("decode AccountPolicy");
        assert_eq!(decoded_policy, policy);

        for fido_mode in [
            Fido2MessageMode::Direct,
            Fido2MessageMode::SshSig {
                hash_alg: SshSigHashAlg::Sha256,
            },
        ] {
            let p256_transcript = fido2_assertion_transcript(
                DEFAULT_FIDO2_APPLICATION,
                FIDO2_FLAG_UP,
                99,
                fido_mode,
                &msg,
            );
            let sig =
                sign_p256_scalar(&fido_p256_scalar, &p256_transcript).expect("sign fido p256");
            let proof = ConsoleLoginProof {
                request_id: challenge.request_id,
                username: challenge.username.clone(),
                public_key: fido_p256_pub.clone(),
                proof: AuthProof::Fido2P256 {
                    flags: FIDO2_FLAG_UP,
                    counter: 99,
                    signature: sig,
                    mode: fido_mode,
                },
            };
            verify_console_login(&decoded_policy.accounts, &challenge, &proof)
                .expect("FIDO2 P-256 console login must verify");
        }
    }

    #[test]
    fn async_client_auth_handshake_authenticates_p256_and_fido2_accounts() {
        use tokio_util::compat::{TokioAsyncReadCompatExt as _, TokioAsyncWriteCompatExt as _};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");

        rt.block_on(async {
            let machine = test_key(70);
            let machine_pub = machine.verifying_key().to_bytes();
            let policy = AuthPolicy::empty();
            let ceiling = SessionGrants::full_worker_ceiling();

            // P-256 Touch ID style account identity.
            let p256_scalar = [0x33u8; 32];
            let p256_pub = AuthPublicKey::P256(p256_public_key_sec1(&p256_scalar).expect("sec1"));
            let p256_grants = SessionGrants {
                inspect_read: Some(ScopeRule::Subtree("/core".to_owned())),
                ..SessionGrants::empty()
            };
            let p256_account = AuthorizedAccount {
                username: "touchid_op".to_owned(),
                public_key: p256_pub.clone(),
                grants: p256_grants.clone(),
                allowed_transports: TransportMask::ALL,
            };
            let p256_identity = ClientIdentity::from_account_signer(
                "touchid_op",
                p256_pub,
                None,
                Arc::new(move |msg| Ok(AuthProof::P256(sign_p256_scalar(&p256_scalar, msg)?))),
            );

            // FIDO2 Ed25519 SSHSIG account identity.
            let fido_seed = [0x44u8; 32];
            let fido_key = SigningKey::from_bytes(&fido_seed);
            let fido_pub = AuthPublicKey::Fido2Ed25519 {
                public_key: fido_key.verifying_key().to_bytes(),
                application: DEFAULT_FIDO2_APPLICATION.to_owned(),
                require_uv: true,
            };
            let fido_account = AuthorizedAccount {
                username: "yubikey_op".to_owned(),
                public_key: fido_pub.clone(),
                grants: p256_grants.clone(),
                allowed_transports: TransportMask::ALL,
            };
            let fido_identity = ClientIdentity::from_account_signer(
                "yubikey_op",
                fido_pub,
                None,
                Arc::new(move |msg| {
                    let mode = Fido2MessageMode::SshSig {
                        hash_alg: SshSigHashAlg::Sha512,
                    };
                    let flags = FIDO2_FLAG_UP | FIDO2_FLAG_UV;
                    let counter = 5;
                    let transcript = fido2_assertion_transcript(
                        DEFAULT_FIDO2_APPLICATION,
                        flags,
                        counter,
                        mode,
                        msg,
                    );
                    let sig = SigningKey::from_bytes(&fido_seed)
                        .sign(&transcript)
                        .to_bytes();
                    Ok(AuthProof::Fido2Ed25519 {
                        flags,
                        counter,
                        signature: sig,
                        mode,
                    })
                }),
            );

            let accounts = vec![p256_account, fido_account];
            for (expected_user, identity) in
                [("touchid_op", p256_identity), ("yubikey_op", fido_identity)]
            {
                let (client_io, server_io) = tokio::io::duplex(16 * 1024);
                let (client_r, client_w) = tokio::io::split(client_io);
                let (server_r, server_w) = tokio::io::split(server_io);
                let mut client_r = client_r.compat();
                let mut client_w = client_w.compat_write();
                let mut server_r = server_r.compat();
                let mut server_w = server_w.compat_write();

                let machine_seed = machine.to_bytes();
                let server_accounts = accounts.clone();
                let server_policy = policy.clone();
                let server_ceiling = ceiling.clone();

                let server_task = tokio::spawn(async move {
                    server_handshake_with_accounts(
                        &mut server_r,
                        &mut server_w,
                        TransportKind::Vsock,
                        &server_policy,
                        &server_accounts,
                        &server_ceiling,
                        machine_pub,
                        1_700_002_000,
                        123,
                        None,
                        None,
                        |challenge| {
                            Ok(sign_machine_identity_seed(
                                &machine_seed,
                                MACHINE_IDENTITY_HANDSHAKE_DOMAIN,
                                challenge,
                            ))
                        },
                    )
                    .await
                });

                let (_hello, granted, session_id) = client_handshake(
                    &mut client_r,
                    &mut client_w,
                    TransportKind::Vsock,
                    &identity,
                    Some(machine_pub),
                    None,
                    None,
                )
                .await
                .expect("account client handshake must succeed");
                let verified = server_task
                    .await
                    .expect("join server task")
                    .expect("server handshake must verify account");
                assert_eq!(session_id, 123);
                assert_eq!(verified.principal, expected_user);
                assert_eq!(granted, p256_grants);
            }
        });
    }

    #[cfg(feature = "host")]
    #[test]
    fn client_handshake_forwards_interleaved_serial_lines_to_console_sink() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build tokio runtime");
        rt.block_on(async {
            use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};

            let machine = SigningKey::from_bytes(&[0x31; 32]);
            let machine_pub = machine.verifying_key().to_bytes();
            let client = SigningKey::from_bytes(&[0x32; 32]);
            let client_pub = client.verifying_key().to_bytes();
            let grants = SessionGrants::full_worker_ceiling();
            let policy = AuthPolicy::single_static_key("ops", client_pub);

            let (client_io, server_io) = tokio::io::duplex(16 * 1024);
            let (client_r, client_w) = tokio::io::split(client_io);
            let (server_r, server_w) = tokio::io::split(server_io);
            let mut client_r = client_r.compat();
            let mut client_w = client_w.compat_write();
            let mut server_r = server_r.compat();
            let mut server_w = server_w.compat_write();

            let machine_seed = machine.to_bytes();
            let server_policy = policy.clone();
            let server_grants = grants.clone();

            let server_task = tokio::spawn(async move {
                let client_hello: ClientHello = read_auth_message(&mut server_r).await?;
                assert_eq!(client_hello.protocol_version, AUTH_PROTOCOL_VERSION);

                // Guest serial output written before ServerHello.
                write_all(
                    &mut server_w,
                    b"INFO [helios_kernel::display] an instance took ownership of the display\n",
                )
                .await?;

                let server_nonce = random_32()?;
                let challenge = compute_handshake_challenge(
                    AUTH_PROTOCOL_VERSION,
                    TransportKind::Serial,
                    server_nonce,
                    1_700_002_000,
                    None,
                    None,
                );
                let hello = ServerHello {
                    protocol_version: AUTH_PROTOCOL_VERSION,
                    transport: TransportKind::Serial,
                    machine_public_key: machine_pub,
                    server_nonce,
                    server_unix_time: 1_700_002_000,
                    tls_binding_required: false,
                    machine_signature: sign_machine_identity_seed(
                        &machine_seed,
                        MACHINE_IDENTITY_HANDSHAKE_DOMAIN,
                        &challenge,
                    ),
                };
                write_auth_message(&mut server_w, &hello).await?;

                // Guest compositor lines interleaved between ServerHello and ServerAuthResult.
                write_all(
                    &mut server_w,
                    b"compositor:online scanout=0 width=1280 height=800\n\
                      compositor:terminal columns=173 rows=45 cell-width=7 cell-height=16 origin=34,34\n",
                )
                .await?;
                flush(&mut server_w).await?;

                let client_auth: ClientAuth = read_auth_message(&mut server_r).await?;
                let verified = verify_client_auth(
                    &server_policy,
                    &server_grants,
                    &hello,
                    None,
                    &client_auth,
                    1_700_002_000,
                )?;
                write_auth_message(
                    &mut server_w,
                    &ServerAuthResult::Accepted {
                        granted: verified.granted,
                        session_id: 77,
                    },
                )
                .await?;
                Ok::<_, AuthError>(())
            });

            let (tx, rx) = async_channel::unbounded();
            let sink = crate::wire::ConsoleLineSink::new(tx);
            let identity = ClientIdentity::from_static_seed(client.to_bytes());
            let (_hello, granted, session_id) = client_handshake_with_console(
                &mut client_r,
                &mut client_w,
                TransportKind::Serial,
                &identity,
                Some(machine_pub),
                None,
                None,
                Some(&sink),
            )
            .await
            .expect("serial handshake with interleaved console lines must succeed");
            server_task
                .await
                .expect("join server task")
                .expect("server handshake succeeds");
            assert_eq!(session_id, 77);
            assert_eq!(granted, grants);

            let mut received = Vec::new();
            while let Ok(line) = rx.try_recv() {
                received.push(line);
            }
            assert_eq!(
                received,
                vec![
                    "INFO [helios_kernel::display] an instance took ownership of the display\\n",
                    "compositor:online scanout=0 width=1280 height=800\\n",
                    "compositor:terminal columns=173 rows=45 cell-width=7 cell-height=16 origin=34,34\\n",
                ]
            );
        });
    }

    #[cfg(feature = "host")]
    #[test]
    fn read_auth_message_detects_guest_panic_and_preserves_partial_magic_byte() {
        let panic_stream = b"panicked at kernel/src/init.rs:10:5:\nKernel panic: boom\n".to_vec();
        let (tx, rx) = async_channel::unbounded();
        let sink = crate::wire::ConsoleLineSink::new(tx);
        let err = futures_lite::future::block_on(read_auth_message_with_console::<_, ClientHello>(
            &mut panic_stream.as_slice(),
            Some(&sink),
        ))
        .expect_err("guest panic during auth sync must fail fast");
        assert!(
            err.to_string().contains("Kernel panic: boom"),
            "unexpected error: {err}"
        );
        let mut lines = Vec::new();
        while let Ok(line) = rx.try_recv() {
            lines.push(line);
        }
        assert_eq!(
            lines,
            vec![
                "panicked at kernel/src/init.rs:10:5:\\n",
                "Kernel panic: boom\\n",
            ]
        );

        let mut encoded = vec![b'x', AUTH_FRAME_MAGIC[0]];
        futures_lite::future::block_on(write_auth_message(
            &mut encoded,
            &ClientHello {
                protocol_version: AUTH_PROTOCOL_VERSION,
            },
        ))
        .expect("encode ClientHello");
        let (tx2, rx2) = async_channel::unbounded();
        let sink2 = crate::wire::ConsoleLineSink::new(tx2);
        let decoded: ClientHello = futures_lite::future::block_on(read_auth_message_with_console(
            &mut encoded.as_slice(),
            Some(&sink2),
        ))
        .expect("decode ClientHello after repeated magic prefix byte");
        assert_eq!(decoded.protocol_version, AUTH_PROTOCOL_VERSION);
        assert_eq!(rx2.try_recv().expect("stray prefix flushed"), "x\\xff");
        assert!(rx2.try_recv().is_err());
    }
}
