//! The key the kernel signs its own compiler's output with.
//!
//! No image carries it: the kernel derives it at bring-up from a 32-byte
//! seed that exists only in this boot's memory and, where the platform
//! has a measured-boot device, in that device's sealed slot. Before the
//! slot is read, the kernel extends [`PAYLOAD_REGISTER`] with the digest
//! of the boot payload it verified, so the seed is released only to the
//! kernel image and loader the pre-kernel chain measured, booting the
//! payload this kernel verified.
//!
//! | Platform | Slot | Seed |
//! | --- | --- | --- |
//! | measured boot | holds a seed sealed to this state | unsealed, the same key as the boot that sealed it |
//! | measured boot | empty, sealed to another state, or not this kernel's | drawn from the root DRBG and sealed to this state |
//! | none | — | drawn from the root DRBG, new every boot |
//!
//! A seed sealed to another state is not recoverable and is not routed
//! around: a new one replaces it, and what the old key signed no longer
//! verifies. A device that fails is a boot failure, never a quiet step
//! down to a per-boot key, which would discard what the device keeps.
//!
//! # Concurrency contract
//!
//! The seed is settled once, on the bootstrap processor, before the
//! program service exists; the device is owned by that call alone. The
//! [`CwasmSigningKey`] it yields is immutable afterwards and held by the
//! program service, so signing and verifying take no lock on any
//! processor.

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

use arrayvec::ArrayVec;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use helios_artifact::bootfs::Fingerprint;
use helios_artifact::{
    ParsedArtifact, TrailerError, sign_payload_trailer_with_key, sign_payload_with_key,
    verify_signed_payload,
};
use helios_hal::measured_boot::{
    MAX_MEASUREMENT_BANKS, MeasuredBoot, MeasuredBootError, MeasurementAlgorithm,
    MeasurementDigest, MeasurementRegister, MeasurementSet, SealedSecret, UnsealRefused,
};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use sha3::{Sha3_256, Sha3_384, Sha3_512};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::RootEntropy;
use crate::bring_up::complete_device_future_at_bring_up;

/// The register the kernel extends with the boot payload it verified.
///
/// PCR 9 is where the UAPI Group's Linux TPM PCR Registry places the
/// initrds a kernel was handed, which is the role the `helios-bootfs`
/// payload plays here; Limine extends the same register with the kernel
/// image and every module it loaded.
pub const PAYLOAD_REGISTER: MeasurementRegister = MeasurementRegister::new(9);

/// The HKDF-SHA256 `info` the compiler-signing key is expanded under.
const CWASM_SIGNING_INFO: &[u8] = b"helios.cwasm-signing.v1";

/// The HKDF-SHA256 `info` the machine identity Ed25519 key is expanded under.
pub const MACHINE_IDENTITY_INFO: &[u8] = b"helios.machine-identity.v1";

/// The HKDF-SHA256 `info` the hibernate image HMAC-SHA256 key is expanded under.
pub const HIBERNATE_AUTH_INFO: &[u8] = b"helios.hibernate-image.v1";

/// Domain separator for [`HibernateAuthKey::fingerprint`].
const HIBERNATE_FINGERPRINT_PREFIX: &[u8] = b"helios.hibernate-auth-fingerprint.v1\0";

/// Fixed protocol prefix prepended to every message signed by [`MachineIdentityKey`].
pub const MACHINE_IDENTITY_SIGNATURE_PREFIX: &[u8] = b"helios.machine-identity.v1\0";

/// Maximum length of a domain-separation tag accepted by [`MachineIdentityKey::sign`].
pub const MAX_MACHINE_IDENTITY_DOMAIN_BYTES: usize = 128;

/// Maximum challenge payload size accepted by [`MachineIdentityKey::sign`].
pub const MAX_MACHINE_IDENTITY_CHALLENGE_BYTES: usize = 64 * 1024;

/// The Ed25519 key the in-kernel compiler's output is signed with, and
/// the only key a written `cwasm` verifies against.
///
/// The private half never leaves this type: it is wiped when the key
/// is dropped, and `Debug` names the public key's fingerprint alone.
pub struct CwasmSigningKey {
    key: SigningKey,
}

impl CwasmSigningKey {
    /// The key HKDF-SHA256 expands from `seed`.
    pub(crate) fn from_seed(seed: &SealedSecret) -> Self {
        let mut okm = Zeroizing::new([0_u8; ed25519_dalek::SECRET_KEY_LENGTH]);
        Hkdf::<Sha256>::new(None, seed.expose())
            .expand(CWASM_SIGNING_INFO, okm.as_mut_slice())
            .unwrap_or_else(|_| {
                panic!("HKDF-SHA256 expands up to 8160 bytes, and an Ed25519 secret is 32")
            });
        Self {
            key: SigningKey::from_bytes(&okm),
        }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// The public key's short name for diagnostics.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of(&self.public_key())
    }

    /// `payload` followed by a trailer that names this key as both its
    /// signer and its issuer.
    pub fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, TrailerError> {
        sign_payload_with_key(payload, &self.key)
    }

    /// Only the encoded signature trailer and footer for `payload`, for
    /// callers that stream `payload` straight to storage without copying it.
    pub fn sign_trailer(&self, payload: &[u8]) -> Result<Vec<u8>, TrailerError> {
        sign_payload_trailer_with_key(payload, &self.key)
    }

    /// The payload of `artifact`, when its trailer was issued by this key.
    pub fn verify<'a>(&self, artifact: &'a [u8]) -> Result<ParsedArtifact<'a>, TrailerError> {
        verify_signed_payload(artifact, &[self.public_key()])
    }
}

impl fmt::Debug for CwasmSigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "CwasmSigningKey({})", self.fingerprint())
    }
}

/// Why [`MachineIdentityKey::sign`] refused a signing request.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum MachineIdentitySignError {
    /// Domain tag was empty, longer than [`MAX_MACHINE_IDENTITY_DOMAIN_BYTES`],
    /// or contained whitespace / non-graphic ASCII bytes.
    #[error(
        "machine identity signing domain must be 1..={MAX_MACHINE_IDENTITY_DOMAIN_BYTES} graphic ASCII bytes"
    )]
    InvalidDomain,
    /// Challenge exceeded [`MAX_MACHINE_IDENTITY_CHALLENGE_BYTES`].
    #[error("machine identity challenge exceeds the {limit}-byte limit")]
    ChallengeTooLarge { limit: u32 },
}

/// Why [`MachineIdentityKey::verify`] rejected a signature.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum MachineIdentityVerifyError {
    #[error(transparent)]
    Message(#[from] MachineIdentitySignError),
    #[error("machine identity signature verification failed")]
    BadSignature,
}

/// Builds the canonical length-prefixed, domain-separated byte sequence
/// signed and verified by [`MachineIdentityKey`]:
///
/// `b"helios.machine-identity.v1\0" || u32_le(domain.len()) || domain || u32_le(challenge.len()) || challenge`
pub fn machine_identity_signing_message(
    domain: &str,
    challenge: &[u8],
) -> Result<Vec<u8>, MachineIdentitySignError> {
    if domain.is_empty()
        || domain.len() > MAX_MACHINE_IDENTITY_DOMAIN_BYTES
        || !domain.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(MachineIdentitySignError::InvalidDomain);
    }
    if challenge.len() > MAX_MACHINE_IDENTITY_CHALLENGE_BYTES {
        return Err(MachineIdentitySignError::ChallengeTooLarge {
            limit: MAX_MACHINE_IDENTITY_CHALLENGE_BYTES as u32,
        });
    }
    let domain_len = domain.len() as u32;
    let challenge_len = challenge.len() as u32;
    let total = MACHINE_IDENTITY_SIGNATURE_PREFIX.len() + 4 + domain.len() + 4 + challenge.len();
    let mut message = Vec::with_capacity(total);
    message.extend_from_slice(MACHINE_IDENTITY_SIGNATURE_PREFIX);
    message.extend_from_slice(&domain_len.to_le_bytes());
    message.extend_from_slice(domain.as_bytes());
    message.extend_from_slice(&challenge_len.to_le_bytes());
    message.extend_from_slice(challenge);
    Ok(message)
}

/// This boot's Ed25519 machine identity key, derived under
/// [`MACHINE_IDENTITY_INFO`] from the same measured-boot sealed or
/// per-boot ephemeral seed as [`CwasmSigningKey`] so the two keys share
/// provenance while remaining cryptographically independent.
pub struct MachineIdentityKey {
    key: SigningKey,
}

impl MachineIdentityKey {
    pub(crate) fn from_seed(seed: &SealedSecret) -> Self {
        let mut okm = Zeroizing::new([0_u8; ed25519_dalek::SECRET_KEY_LENGTH]);
        Hkdf::<Sha256>::new(None, seed.expose())
            .expand(MACHINE_IDENTITY_INFO, okm.as_mut_slice())
            .unwrap_or_else(|_| {
                panic!("HKDF-SHA256 expands up to 8160 bytes, and an Ed25519 secret is 32")
            });
        Self {
            key: SigningKey::from_bytes(&okm),
        }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of(&self.public_key())
    }

    /// Signs `challenge` under `domain` using the canonical length-prefixed
    /// domain-separated transcript.
    pub fn sign(
        &self,
        domain: &str,
        challenge: &[u8],
    ) -> Result<[u8; 64], MachineIdentitySignError> {
        let message = machine_identity_signing_message(domain, challenge)?;
        Ok(self.key.sign(&message).to_bytes())
    }

    /// Verifies `signature` over `(domain, challenge)` against this key's
    /// public half.
    pub fn verify(
        &self,
        domain: &str,
        challenge: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), MachineIdentityVerifyError> {
        let message = machine_identity_signing_message(domain, challenge)?;
        let sig = Signature::from_bytes(signature);
        self.key
            .verifying_key()
            .verify(&message, &sig)
            .map_err(|_| MachineIdentityVerifyError::BadSignature)
    }
}

impl fmt::Debug for MachineIdentityKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "MachineIdentityKey({})", self.fingerprint())
    }
}

/// The symmetric HMAC-SHA256 key authenticating hibernate images.
///
/// Derived via HKDF-SHA256 under [`HIBERNATE_AUTH_INFO`] from the 32-byte
/// machine seed, and only ever materialized when that seed came from a
/// non-ephemeral TPM-sealed slot ([`SeedSource::Unsealed`] or
/// [`SeedSource::Provisioned`]). An ephemeral seed yields no key so
/// hibernate refuses to produce or accept unauthenticated images.
///
/// Key bytes are zeroized on drop and never printed by `Debug`.
pub struct HibernateAuthKey {
    key: Zeroizing<[u8; 32]>,
}

impl HibernateAuthKey {
    /// Expands the hibernate authentication key from `seed`.
    pub(crate) fn from_seed(seed: &SealedSecret) -> Self {
        let mut okm = Zeroizing::new([0_u8; 32]);
        Hkdf::<Sha256>::new(None, seed.expose())
            .expand(HIBERNATE_AUTH_INFO, okm.as_mut_slice())
            .unwrap_or_else(|_| {
                panic!("HKDF-SHA256 expands up to 8160 bytes, and a hibernate key is 32")
            });
        Self { key: okm }
    }

    /// Computes a 32-byte HMAC-SHA256 tag over `message`.
    pub fn compute_mac(&self, message: &[u8]) -> [u8; 32] {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.key.as_slice())
            .expect("HMAC-SHA256 accepts keys of any length");
        mac.update(message);
        mac.finalize().into_bytes().into()
    }

    /// Verifies `expected_tag` over `message` in constant time.
    pub fn verify_mac(&self, message: &[u8], expected_tag: &[u8; 32]) -> bool {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.key.as_slice())
            .expect("HMAC-SHA256 accepts keys of any length");
        mac.update(message);
        mac.verify_slice(expected_tag).is_ok()
    }

    /// Non-secret diagnostic fingerprint derived by hashing the key under
    /// a dedicated domain prefix.
    pub fn fingerprint(&self) -> Fingerprint {
        let mut hasher = Sha256::new();
        hasher.update(HIBERNATE_FINGERPRINT_PREFIX);
        hasher.update(self.key.as_slice());
        let digest: [u8; 32] = hasher.finalize().into();
        Fingerprint::of(&digest)
    }
}

impl fmt::Debug for HibernateAuthKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "HibernateAuthKey({})", self.fingerprint())
    }
}

/// Where this boot's seed came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedSource {
    /// The measured-boot device released the seed an earlier boot of
    /// the same measured state sealed.
    Unsealed,
    /// The device released nothing, so a new seed was drawn and sealed
    /// to this boot's state.
    Provisioned(ProvisionCause),
    /// The platform has no measured-boot device: the seed was drawn for
    /// this boot and dies with it.
    Ephemeral,
}

impl SeedSource {
    /// The word the boot line names the source with.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unsealed => "unsealed",
            Self::Provisioned(_) => "provisioned-and-sealed",
            Self::Ephemeral => "ephemeral",
        }
    }
}

/// Why the device released no seed, so that a new one was sealed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProvisionCause {
    /// Nothing was sealed yet.
    Empty,
    /// The seed in the slot is bound to another measured state: another
    /// kernel, loader or payload.
    StateChanged,
    /// The slot was not defined the way the contract defines it, which
    /// only someone holding the device's owner authorization can do.
    ForeignSlot,
}

impl ProvisionCause {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::StateChanged => "state-changed",
            Self::ForeignSlot => "foreign-slot",
        }
    }
}

/// Why the seed could not be settled. Each is a device failure, and
/// each stops the boot.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum SigningKeyError {
    #[error("extending {register} with the boot payload digest failed: {source}")]
    Measure {
        register: MeasurementRegister,
        source: MeasuredBootError,
    },
    #[error("reading the sealed signing seed bound to registers {bound_to:#x} failed: {source}")]
    Unseal {
        bound_to: u32,
        source: MeasuredBootError,
    },
    #[error("sealing a new signing seed to registers {bound_to:#x} failed: {source}")]
    Seal {
        bound_to: u32,
        source: MeasuredBootError,
    },
}

/// This boot's compiler-signing, machine-identity, and hibernate-image
/// keys and where their shared seed came from.
#[derive(Debug)]
pub struct SettledSigningKey {
    pub key: CwasmSigningKey,
    pub machine_identity: MachineIdentityKey,
    /// Present only when the seed came from a TPM-sealed slot
    /// ([`SeedSource::Unsealed`] or [`SeedSource::Provisioned`]); `None`
    /// for [`SeedSource::Ephemeral`].
    pub hibernate_auth: Option<HibernateAuthKey>,
    pub source: SeedSource,
    /// The registers the seed is sealed to; empty for an ephemeral seed.
    pub bound_to: MeasurementSet,
}

/// Hashes `payload` with `algorithm` for a PCR bank extend.
fn digest_for_bank(algorithm: MeasurementAlgorithm, payload: &[u8]) -> MeasurementDigest {
    match algorithm {
        MeasurementAlgorithm::Sha1 => MeasurementDigest::Sha1(Sha1::digest(payload).into()),
        MeasurementAlgorithm::Sha256 => MeasurementDigest::Sha256(Sha256::digest(payload).into()),
        MeasurementAlgorithm::Sha384 => MeasurementDigest::Sha384(Sha384::digest(payload).into()),
        MeasurementAlgorithm::Sha512 => MeasurementDigest::Sha512(Sha512::digest(payload).into()),
        MeasurementAlgorithm::Sha3_256 => {
            MeasurementDigest::Sha3_256(Sha3_256::digest(payload).into())
        }
        MeasurementAlgorithm::Sha3_384 => {
            MeasurementDigest::Sha3_384(Sha3_384::digest(payload).into())
        }
        MeasurementAlgorithm::Sha3_512 => {
            MeasurementDigest::Sha3_512(Sha3_512::digest(payload).into())
        }
    }
}

/// Settles this boot's compiler-signing and machine-identity keys.
///
/// With a device, `payload` is hashed for every active bank that keeps
/// [`PAYLOAD_REGISTER`] and extended into it in one operation; only then is
/// the slot bound to the kernel image registers and that register read. A seed
/// it does not release is replaced by a fresh one from `entropy`, sealed to
/// the same registers. Without one, the seed is drawn from `entropy` for this
/// boot alone.
pub async fn settle_signing_key<Device: MeasuredBoot>(
    measured_boot: Option<&mut Device>,
    payload: &[u8],
    entropy: &RootEntropy,
) -> Result<SettledSigningKey, SigningKeyError> {
    let Some(device) = measured_boot else {
        let seed = draw_seed(entropy);
        return Ok(SettledSigningKey {
            key: CwasmSigningKey::from_seed(&seed),
            machine_identity: MachineIdentityKey::from_seed(&seed),
            hibernate_auth: None,
            source: SeedSource::Ephemeral,
            bound_to: MeasurementSet::empty(),
        });
    };

    let mut digests = ArrayVec::<MeasurementDigest, MAX_MEASUREMENT_BANKS>::new();
    for bank in device.banks() {
        if bank.registers.contains(PAYLOAD_REGISTER) {
            digests.push(digest_for_bank(bank.algorithm, payload));
        }
    }

    device
        .extend(PAYLOAD_REGISTER, &digests)
        .await
        .map_err(|source| SigningKeyError::Measure {
            register: PAYLOAD_REGISTER,
            source,
        })?;
    let bound_to = device.kernel_image_registers().with(PAYLOAD_REGISTER);
    let cause = match device.load_sealed(bound_to).await {
        Ok(seed) => {
            return Ok(SettledSigningKey {
                key: CwasmSigningKey::from_seed(&seed),
                machine_identity: MachineIdentityKey::from_seed(&seed),
                hibernate_auth: Some(HibernateAuthKey::from_seed(&seed)),
                source: SeedSource::Unsealed,
                bound_to,
            });
        }
        Err(UnsealRefused::Empty) => ProvisionCause::Empty,
        Err(UnsealRefused::StateChanged) => ProvisionCause::StateChanged,
        Err(UnsealRefused::ForeignSlot) => ProvisionCause::ForeignSlot,
        Err(UnsealRefused::Device(source)) => {
            return Err(SigningKeyError::Unseal {
                bound_to: bound_to.bits(),
                source,
            });
        }
    };
    let seed = draw_seed(entropy);
    device
        .store_sealed(bound_to, &seed)
        .await
        .map_err(|source| SigningKeyError::Seal {
            bound_to: bound_to.bits(),
            source,
        })?;
    Ok(SettledSigningKey {
        key: CwasmSigningKey::from_seed(&seed),
        machine_identity: MachineIdentityKey::from_seed(&seed),
        hibernate_auth: Some(HibernateAuthKey::from_seed(&seed)),
        source: SeedSource::Provisioned(cause),
        bound_to,
    })
}

/// Settles the keys during bring-up, states which path they took, and
/// stops the boot when the device failed.
///
/// It runs before the executor starts, so the device's futures are
/// driven by [`complete_device_future_at_bring_up`]: the measured-boot
/// contract makes every operation wait on nothing but the device.
pub(crate) fn settle_signing_key_at_bring_up<Device: MeasuredBoot>(
    measured_boot: Option<&mut Device>,
    payload: &[u8],
    entropy: &RootEntropy,
) -> SettledSigningKey {
    let settled =
        complete_device_future_at_bring_up(settle_signing_key(measured_boot, payload, entropy))
            .unwrap_or_else(|error| {
                panic!("the compiler-signing key could not be settled: {error}")
            });
    if settled.source == SeedSource::Provisioned(ProvisionCause::ForeignSlot) {
        tracing::warn!(
            "the sealed slot was not defined by this kernel; someone with the device's owner \
             authorization replaced it, and a new seed now takes its place"
        );
    }
    let cause = match settled.source {
        SeedSource::Provisioned(cause) => cause.label(),
        SeedSource::Unsealed | SeedSource::Ephemeral => "none",
    };
    tracing::info!(
        seed = settled.source.label(),
        cause,
        bound_to = format_args!("{:#x}", settled.bound_to.bits()),
        signer = %settled.key.fingerprint(),
        identity = %settled.machine_identity.fingerprint(),
        hibernate_auth = settled.hibernate_auth.is_some(),
        "compiler-signing key settled"
    );
    settled
}

/// Settles the boot's signing, machine-identity, and hibernate-authentication
/// keys from the kernel's measured-boot device and installs them on
/// `runtime_state`.
///
/// Bare-metal backends call this on the bootstrap processor immediately after
/// seeding [`RootEntropy`] and before probing for a hibernate image on disk,
/// so [`RuntimeState::hibernate_auth_key`] is available for early-boot resume
/// verification without running TPM settlement a second time during program
/// service installation.
pub fn settle_boot_signing_keys<
    CpuImpl,
    WatchdogImpl,
    MeasuredBootImpl,
    ProgramService,
    NetworkService,
    StorageImpl,
    VsockImpl,
>(
    kernel: &crate::Kernel<CpuImpl, WatchdogImpl, MeasuredBootImpl>,
    runtime_state: &crate::RuntimeState<ProgramService, NetworkService, StorageImpl, VsockImpl>,
) where
    CpuImpl: helios_hal::cpu::Cpu + Clone,
    WatchdogImpl: helios_hal::watchdog::Watchdog + Clone,
    MeasuredBootImpl: MeasuredBoot,
    ProgramService: Clone,
    NetworkService: Clone,
    StorageImpl: crate::Storage,
    VsockImpl: Clone,
{
    let mut measured_boot = kernel.take_measured_boot();
    let settled = settle_signing_key_at_bring_up(
        measured_boot.as_mut(),
        runtime_state.payload_body(),
        runtime_state.root_entropy(),
    );
    runtime_state.install_settled_signing_key(settled);
}

/// A new seed from the root DRBG, written straight into the secret.
fn draw_seed(entropy: &RootEntropy) -> SealedSecret {
    SealedSecret::filled_by(|bytes| entropy.fill(bytes))
}

#[cfg(test)]
mod tests {
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    use helios_hal::measured_boot::{MeasurementBank, NoMeasuredBoot};
    use helios_hal::measured_boot_model::{MeasuredBootModel, Operation, OperationKind};

    use super::*;
    use crate::machine::MachineGeneration;
    use crate::test_support::TestCpu;

    const PCR4: MeasurementRegister = MeasurementRegister::new(4);
    const KERNEL_IMAGE: MeasurementSet = MeasurementSet::of(&[PCR4, PAYLOAD_REGISTER]);
    const BOUND: MeasurementSet = KERNEL_IMAGE.with(PAYLOAD_REGISTER);

    /// The model never suspends, so one poll completes every operation.
    fn complete<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("settling the key against the in-memory device suspended"),
        }
    }

    /// A boot's root DRBG. Each boot draws from a different processor
    /// source, as two boots of one machine do.
    fn entropy(boot: u8) -> RootEntropy {
        RootEntropy::from_platform(
            &TestCpu::with_entropy(boot),
            None,
            None,
            MachineGeneration::new(None),
        )
        .expect("a processor source seeds the root")
    }

    fn payload(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn extend_all(device: &mut MeasuredBootModel, register: MeasurementRegister, bytes: &[u8]) {
        let mut digests = ArrayVec::<MeasurementDigest, MAX_MEASUREMENT_BANKS>::new();
        for bank in device.banks() {
            if bank.registers.contains(register) {
                digests.push(digest_for_bank(bank.algorithm, bytes));
            }
        }
        complete(device.extend(register, &digests)).unwrap();
    }

    /// One boot: the pre-kernel chain measures the loader and the
    /// kernel, then the kernel settles its key for `payload`.
    fn boot(
        device: &mut MeasuredBootModel,
        boot_number: u8,
        payload: &[u8],
    ) -> Result<SettledSigningKey, SigningKeyError> {
        device.power_cycle();
        extend_all(device, PCR4, b"loader");
        extend_all(device, PAYLOAD_REGISTER, b"kernel");
        complete(settle_signing_key(
            Some(device),
            payload,
            &entropy(boot_number),
        ))
    }

    fn ephemeral(boot: u8) -> SettledSigningKey {
        complete(settle_signing_key(
            None::<&mut NoMeasuredBoot>,
            &payload(0x01),
            &entropy(boot),
        ))
        .expect("a platform without a device always settles a key")
    }

    #[test]
    fn the_same_measured_state_keeps_the_key_across_boots() {
        let mut device = MeasuredBootModel::new(KERNEL_IMAGE);
        let first = boot(&mut device, 1, &payload(0x01)).unwrap();
        assert_eq!(first.source, SeedSource::Provisioned(ProvisionCause::Empty));
        assert_eq!(first.bound_to, BOUND);

        let second = boot(&mut device, 2, &payload(0x01)).unwrap();
        assert_eq!(second.source, SeedSource::Unsealed);
        assert_eq!(second.key.public_key(), first.key.public_key());
    }

    #[test]
    fn a_changed_payload_is_refused_and_its_new_key_is_kept() {
        let mut device = MeasuredBootModel::new(KERNEL_IMAGE);
        let original = boot(&mut device, 1, &payload(0x01)).unwrap();

        let rebuilt = boot(&mut device, 2, &payload(0x02)).unwrap();
        assert_eq!(
            rebuilt.source,
            SeedSource::Provisioned(ProvisionCause::StateChanged)
        );
        assert_ne!(rebuilt.key.public_key(), original.key.public_key());

        let again = boot(&mut device, 3, &payload(0x02)).unwrap();
        assert_eq!(again.source, SeedSource::Unsealed);
        assert_eq!(again.key.public_key(), rebuilt.key.public_key());

        // The original payload's seed was replaced, not kept beside the
        // new one: booting it again provisions a third key.
        let restored = boot(&mut device, 4, &payload(0x01)).unwrap();
        assert_eq!(
            restored.source,
            SeedSource::Provisioned(ProvisionCause::StateChanged)
        );
        assert_ne!(restored.key.public_key(), original.key.public_key());
    }

    #[test]
    fn a_foreign_slot_is_replaced_by_a_sealed_seed() {
        let mut device = MeasuredBootModel::new(KERNEL_IMAGE);
        device.plant_foreign_slot();
        let replaced = boot(&mut device, 1, &payload(0x01)).unwrap();
        assert_eq!(
            replaced.source,
            SeedSource::Provisioned(ProvisionCause::ForeignSlot)
        );
        let next = boot(&mut device, 2, &payload(0x01)).unwrap();
        assert_eq!(next.source, SeedSource::Unsealed);
        assert_eq!(next.key.public_key(), replaced.key.public_key());
    }

    #[test]
    fn without_a_device_every_boot_has_a_new_key() {
        let first = ephemeral(1);
        let second = ephemeral(2);
        assert_eq!(first.source, SeedSource::Ephemeral);
        assert_eq!(first.bound_to, MeasurementSet::empty());
        assert_ne!(first.key.public_key(), second.key.public_key());
    }

    #[test]
    fn the_payload_is_measured_before_the_slot_is_read() {
        let mut device = MeasuredBootModel::new(KERNEL_IMAGE);
        let body = payload(0x01);
        let expected = alloc::vec![digest_for_bank(MeasurementAlgorithm::Sha256, &body)];
        boot(&mut device, 1, &body).unwrap();
        let kernel_ops = &device.journal()[2..];
        assert_eq!(
            kernel_ops,
            [
                Operation::Extend {
                    register: PAYLOAD_REGISTER,
                    digests: expected.clone(),
                },
                Operation::LoadSealed { bound_to: BOUND },
                Operation::StoreSealed { bound_to: BOUND },
            ]
        );

        boot(&mut device, 2, &body).unwrap();
        assert_eq!(
            &device.journal()[2..],
            [
                Operation::Extend {
                    register: PAYLOAD_REGISTER,
                    digests: expected,
                },
                Operation::LoadSealed { bound_to: BOUND },
            ]
        );
    }

    #[test]
    fn settling_extends_every_active_bank_with_its_own_payload_digest() {
        let all = MeasurementSet::from_bits(u32::MAX);
        let banks = [
            MeasurementBank {
                algorithm: MeasurementAlgorithm::Sha1,
                registers: all,
            },
            MeasurementBank {
                algorithm: MeasurementAlgorithm::Sha256,
                registers: all,
            },
            MeasurementBank {
                algorithm: MeasurementAlgorithm::Sha384,
                registers: all,
            },
            MeasurementBank {
                algorithm: MeasurementAlgorithm::Sha512,
                registers: all,
            },
        ];
        let mut device = MeasuredBootModel::with_banks(KERNEL_IMAGE, &banks);
        let body = b"helios-bootfs-body";
        boot(&mut device, 1, body).unwrap();
        for bank in banks {
            let history = device
                .register_history(bank.algorithm, PAYLOAD_REGISTER)
                .expect("every active bank keeps PCR 9");
            assert_eq!(
                history,
                &[
                    digest_for_bank(bank.algorithm, b"kernel"),
                    digest_for_bank(bank.algorithm, body),
                ],
                "bank {} must receive the kernel and payload digests in order",
                bank.algorithm
            );
        }
    }

    #[test]
    fn the_seed_is_bound_to_the_payload_register_even_when_the_chain_does_not_name_it() {
        let mut device = MeasuredBootModel::new(MeasurementSet::of(&[PCR4]));
        let settled = boot(&mut device, 1, &payload(0x01)).unwrap();
        assert_eq!(settled.bound_to, BOUND);
    }

    const FAULT: MeasuredBootError = MeasuredBootError::Interface {
        what: "a status register that never settles",
    };

    #[test]
    fn a_failed_extend_stops_before_the_slot_is_touched() {
        let mut device = MeasuredBootModel::new(KERNEL_IMAGE);
        device.power_cycle();
        device.fail_next(OperationKind::Extend, FAULT);
        let error = complete(settle_signing_key(
            Some(&mut device),
            &payload(0x01),
            &entropy(1),
        ))
        .unwrap_err();
        assert_eq!(
            error,
            SigningKeyError::Measure {
                register: PAYLOAD_REGISTER,
                source: FAULT,
            }
        );
        assert_eq!(device.journal().len(), 1);
    }

    #[test]
    fn a_failed_unseal_is_an_error_and_not_a_new_seed() {
        let mut device = MeasuredBootModel::new(KERNEL_IMAGE);
        boot(&mut device, 1, &payload(0x01)).unwrap();
        device.power_cycle();
        device.fail_next(OperationKind::LoadSealed, FAULT);
        let error = complete(settle_signing_key(
            Some(&mut device),
            &payload(0x01),
            &entropy(2),
        ))
        .unwrap_err();
        assert_eq!(
            error,
            SigningKeyError::Unseal {
                bound_to: BOUND.bits(),
                source: FAULT,
            }
        );
        assert!(
            device
                .journal()
                .iter()
                .all(|operation| operation.kind() != OperationKind::StoreSealed),
            "a device that failed to unseal must not have its slot overwritten"
        );
    }

    #[test]
    fn a_failed_seal_is_an_error_and_not_an_ephemeral_key() {
        let mut device = MeasuredBootModel::new(KERNEL_IMAGE);
        device.fail_next(OperationKind::StoreSealed, FAULT);
        let error = boot(&mut device, 1, &payload(0x01)).unwrap_err();
        assert_eq!(
            error,
            SigningKeyError::Seal {
                bound_to: BOUND.bits(),
                source: FAULT,
            }
        );
    }

    #[test]
    #[should_panic(expected = "the compiler-signing key could not be settled")]
    fn bring_up_stops_the_boot_on_a_device_failure() {
        let mut device = MeasuredBootModel::new(KERNEL_IMAGE);
        device.fail_next(OperationKind::Extend, FAULT);
        settle_signing_key_at_bring_up(Some(&mut device), &payload(0x01), &entropy(1));
    }

    #[test]
    fn a_key_verifies_what_it_signed_and_nothing_another_key_signed() {
        let first = ephemeral(1).key;
        let second = ephemeral(2).key;
        let signed = first.sign(b"payload").expect("a trailer encodes");
        let parsed = first.verify(&signed).expect("its own signature verifies");
        assert_eq!(parsed.payload(), b"payload");
        assert_eq!(
            second.verify(&signed).err(),
            Some(TrailerError::UntrustedSigner)
        );
    }

    #[test]
    fn a_key_prints_its_fingerprint_and_no_secret() {
        let key = CwasmSigningKey::from_seed(&SealedSecret::new([0x11; SealedSecret::LEN]));
        assert_eq!(
            alloc::format!("{key:?}"),
            alloc::format!("CwasmSigningKey({})", key.fingerprint())
        );
    }

    #[test]
    fn the_key_is_hkdf_sha256_of_the_seed_under_the_cwasm_info() {
        let seed = SealedSecret::new([0x11; SealedSecret::LEN]);
        let mut expected = [0_u8; 32];
        Hkdf::<Sha256>::new(None, seed.expose())
            .expand(b"helios.cwasm-signing.v1", &mut expected)
            .unwrap();
        assert_eq!(
            CwasmSigningKey::from_seed(&seed).public_key(),
            SigningKey::from_bytes(&expected).verifying_key().to_bytes()
        );
    }

    #[test]
    fn machine_identity_key_is_domain_separated_from_cwasm_key_and_across_challenges() {
        let seed = SealedSecret::new([0x42; SealedSecret::LEN]);
        let cwasm = CwasmSigningKey::from_seed(&seed);
        let identity = MachineIdentityKey::from_seed(&seed);
        assert_ne!(
            cwasm.public_key(),
            identity.public_key(),
            "separate HKDF info labels must yield distinct Ed25519 keys from one seed"
        );
        assert_eq!(
            alloc::format!("{identity:?}"),
            alloc::format!("MachineIdentityKey({})", identity.fingerprint())
        );

        let mut expected = [0_u8; 32];
        Hkdf::<Sha256>::new(None, seed.expose())
            .expand(MACHINE_IDENTITY_INFO, &mut expected)
            .unwrap();
        assert_eq!(
            identity.public_key(),
            SigningKey::from_bytes(&expected).verifying_key().to_bytes()
        );

        // Sealed boots keep the same machine identity key across reboots.
        let mut device = MeasuredBootModel::new(KERNEL_IMAGE);
        let first = boot(&mut device, 1, &payload(0x09)).unwrap();
        let second = boot(&mut device, 2, &payload(0x09)).unwrap();
        assert_eq!(
            first.machine_identity.public_key(),
            second.machine_identity.public_key()
        );

        // Domain-separated challenge signing & boundary-shift resistance.
        let sig = identity.sign("helios.rpc.peer.v1", b"nonce-123").unwrap();
        identity
            .verify("helios.rpc.peer.v1", b"nonce-123", &sig)
            .expect("matching domain and challenge verify");
        assert_eq!(
            identity.verify("helios.rpc.peer.v2", b"nonce-123", &sig),
            Err(MachineIdentityVerifyError::BadSignature)
        );
        // Shifting bytes across the `(domain, challenge)` boundary must fail.
        let shift_sig = identity.sign("ab", b"c").unwrap();
        assert_eq!(
            identity.verify("a", b"bc", &shift_sig),
            Err(MachineIdentityVerifyError::BadSignature)
        );

        // Domain & challenge bounds.
        assert_eq!(
            identity.sign("", b"x"),
            Err(MachineIdentitySignError::InvalidDomain)
        );
        assert_eq!(
            identity.sign("bad domain", b"x"),
            Err(MachineIdentitySignError::InvalidDomain)
        );
        assert_eq!(
            identity.sign("bad\0domain", b"x"),
            Err(MachineIdentitySignError::InvalidDomain)
        );
        let long_domain = "d".repeat(MAX_MACHINE_IDENTITY_DOMAIN_BYTES + 1);
        assert_eq!(
            identity.sign(&long_domain, b"x"),
            Err(MachineIdentitySignError::InvalidDomain)
        );
        let big_challenge = alloc::vec![0_u8; MAX_MACHINE_IDENTITY_CHALLENGE_BYTES + 1];
        assert_eq!(
            identity.sign("helios.attest.v1", &big_challenge),
            Err(MachineIdentitySignError::ChallengeTooLarge {
                limit: MAX_MACHINE_IDENTITY_CHALLENGE_BYTES as u32,
            })
        );
    }

    #[test]
    fn hibernate_auth_key_requires_sealed_seed_and_authenticates_messages() {
        // Ephemeral seeds never materialize a hibernate authentication key.
        let eph = ephemeral(1);
        assert_eq!(eph.source, SeedSource::Ephemeral);
        assert!(
            eph.hibernate_auth.is_none(),
            "ephemeral seed must not produce a HibernateAuthKey"
        );

        // Sealed boots materialize the same key across provisioned and unsealed boots.
        let mut device = MeasuredBootModel::new(KERNEL_IMAGE);
        let first = boot(&mut device, 1, &payload(0x0b)).unwrap();
        assert!(matches!(first.source, SeedSource::Provisioned(_)));
        let first_key = first
            .hibernate_auth
            .as_ref()
            .expect("provisioned TPM seed yields HibernateAuthKey");

        let second = boot(&mut device, 2, &payload(0x0b)).unwrap();
        assert_eq!(second.source, SeedSource::Unsealed);
        let second_key = second
            .hibernate_auth
            .as_ref()
            .expect("unsealed TPM seed yields HibernateAuthKey");
        assert_eq!(first_key.fingerprint(), second_key.fingerprint());

        let tag = first_key.compute_mac(b"hibernate-header-bytes");
        assert!(second_key.verify_mac(b"hibernate-header-bytes", &tag));
        let mut bad_tag = tag;
        bad_tag[0] ^= 0x80;
        assert!(!second_key.verify_mac(b"hibernate-header-bytes", &bad_tag));
        assert!(!second_key.verify_mac(b"tampered-header-bytes", &tag));

        // Domain-separated from cwasm and machine identity keys.
        let seed = SealedSecret::new([0x5a; SealedSecret::LEN]);
        let hib = HibernateAuthKey::from_seed(&seed);
        let mut expected = [0_u8; 32];
        Hkdf::<Sha256>::new(None, seed.expose())
            .expand(HIBERNATE_AUTH_INFO, &mut expected)
            .unwrap();
        let mut ref_mac = Hmac::<Sha256>::new_from_slice(&expected).unwrap();
        ref_mac.update(b"check");
        let ref_tag: [u8; 32] = ref_mac.finalize().into_bytes().into();
        assert_eq!(hib.compute_mac(b"check"), ref_tag);

        // Debug prints only the non-secret fingerprint.
        assert_eq!(
            alloc::format!("{hib:?}"),
            alloc::format!("HibernateAuthKey({})", hib.fingerprint())
        );
    }
}
