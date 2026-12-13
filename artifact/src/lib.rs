#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod bootfs;
mod isa;

pub use isa::{
    CwasmIsaLevels, CwasmTarget, IsaFeature, IsaLevel, IsaLevelError, NativeFeatureProbe,
    ProbeAnswers, cwasm_target_isa_levels,
};

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use helios_hal::cpu::GUEST_STACK_LIMIT_OFFSET;
use serde::{Deserialize, Serialize};
use serde_big_array::BigArray;
use thiserror::Error;

pub const TRAILER_MAGIC: &[u8; 8] = b"HLCWSG01";
pub const TRAILER_VERSION: u8 = 1;
/// Virtual bytes reserved behind every linear memory.
///
/// A wasm32 guest can only address 4 GiB, so a reservation of exactly that
/// much means every in-bounds address is inside the reservation and Cranelift
/// needs no explicit bounds check: an access past the guest's committed pages
/// lands on reserved-but-uncommitted memory and faults. Both the kernel
/// engine and the compiler plugin that produces its cwasm have to agree on
/// this number, which is why it lives here rather than in either of them.
pub const CWASM_MEMORY_RESERVATION: u64 = 1 << 32;

/// Guard bytes reserved past the end of every linear memory.
///
/// Cranelift folds a static offset smaller than this into the access instead
/// of emitting a bounds check for it, so the guard region is what makes
/// constant-offset accesses free. 32 MiB is Wasmtime's own default and is
/// rounded up from the largest static offset SpiderMonkey measured across a
/// large corpus of wasm modules.
pub const CWASM_MEMORY_GUARD_SIZE: u64 = 32 << 20;

/// Whether cwasm artifacts for `target` may use 128-bit wasm SIMD.
///
/// Cranelift's riscv64 backend can only lower 128-bit vector operations when
/// the V extension (`has_v`) is available, and the riscv64gc kernel target
/// does not provide it; compiling a SIMD-bearing module there aborts inside
/// Cranelift instead of returning an error.
pub fn cwasm_target_supports_wasm_simd(target: &str) -> bool {
    !target.starts_with("riscv64")
}

/// Where code compiled for `target` finds the stack limit its interruption
/// checks compare against: `Some(offset)` when it is the word at `offset` in
/// the executing processor's local block, `None` when it is the store's own
/// runtime context.
///
/// A bare-metal Helios kernel keeps the word in every processor's block at
/// [`GUEST_STACK_LIMIT_OFFSET`], which makes each check one compare against
/// a processor-relative address with no register held for it. The hosted
/// backend runs guests as threads of a host process and keeps the limit in
/// the store. The compiler and the kernel engine both take the location from
/// here, and the engine refuses a cwasm compiled for the other one.
pub fn cwasm_target_guest_stack_limit_offset(target: &str) -> Option<i32> {
    let os = target.split('-').nth(2);
    (os == Some("none")).then_some(GUEST_STACK_LIMIT_OFFSET)
}

/// The frame size above which compiled code checks the stack in the
/// function's prologue, before the frame is allocated.
///
/// The stack-limit checks the kernel's guests make otherwise run after the
/// prologue has allocated and probed the frame, so a frame much larger than
/// what the kernel has committed past the limit touches memory it has not
/// committed. A function whose frame (fixed frame, clobber saves, outgoing
/// arguments and frame setup area) exceeds this threshold compares the
/// lowest address of its frame with the limit first, and the kernel commits
/// the stack below it before any byte of the frame is written. A smaller
/// frame is covered by the host reserve the kernel keeps committed under
/// every checked stack pointer (`FIBER_STACK_HOST_RESERVE`), which is
/// sized with this number in it: the reserve less this threshold is what
/// host code called from a guest function may use.
///
/// 16 KiB is the size chosen in helios#535: a smaller one puts the prologue
/// check on more functions, a larger one needs a larger reserve. The
/// compiler and the kernel engine both set it, and Wasmtime refuses a
/// `cwasm` compiled with another threshold, or with none, when it is
/// loaded. A Winch compile cannot carry it, so the kernel engine refuses
/// its output.
pub const CWASM_STACK_LIMIT_LARGE_FRAME: u32 = 16 * 1024;
/// The code protection the machine code of a cwasm artifact carries.
///
/// It is part of an artifact's compatibility: the compiler records it in the
/// artifact's version string through [`Self::module_version`], and the kernel
/// engine, which requires the protection [`cwasm_target_code_protection`]
/// names for its target, refuses an artifact whose string differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CwasmCodeProtection {
    /// Every function that sets up a frame signs its return address and
    /// authenticates it before returning.
    pub return_addresses_signed: bool,
    /// Every indirect-branch target begins with a BTI landing pad and
    /// indirect tail calls route through `x16`.
    pub branch_targets_identified: bool,
}

impl CwasmCodeProtection {
    /// Code that carries no protection.
    pub const NONE: Self = Self {
        return_addresses_signed: false,
        branch_targets_identified: false,
    };

    /// The version string a Wasmtime engine records in, and requires of, an
    /// artifact with this protection, given the string it uses without one
    /// (`wasmtime`). `None` means the engine keeps its default strategy, so
    /// an unprotected artifact is byte-identical to one built before the
    /// protection was recorded.
    ///
    /// The string is a compatibility key compared for byte equality, not a
    /// document.
    pub fn module_version(self, wasmtime: &str) -> Option<String> {
        match (self.return_addresses_signed, self.branch_targets_identified) {
            (false, false) => None,
            (true, false) => Some(format!("{wasmtime}+return-address-signing")),
            (false, true) => Some(format!("{wasmtime}+bti")),
            (true, true) => Some(format!("{wasmtime}+return-address-signing+bti")),
        }
    }
}

/// The code protection every Cranelift-compiled cwasm artifact for `target`
/// carries, at any of its ISA levels. It is derived from the settings every
/// level's Cranelift flags include
/// ([`CwasmIsaLevels::cranelift_settings`]), so the two cannot drift apart.
pub fn cwasm_target_code_protection(target: &str) -> CwasmCodeProtection {
    let settings = cwasm_target_isa_levels(target).cranelift_settings();
    CwasmCodeProtection {
        return_addresses_signed: settings.contains(&isa::SIGN_RETURN_ADDRESS),
        branch_targets_identified: settings.contains(&isa::USE_BTI),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SignatureAlgorithm {
    Ed25519 = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerCertificate {
    pub public_key: [u8; 32],
    pub issuer_public_key: [u8; 32],
    #[serde(with = "BigArray")]
    pub issuer_signature: [u8; 64],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureTrailer {
    pub version: u8,
    pub algorithm: SignatureAlgorithm,
    pub signer: SignerCertificate,
    #[serde(with = "BigArray")]
    pub payload_signature: [u8; 64],
}

impl SignatureTrailer {
    pub const fn new(
        algorithm: SignatureAlgorithm,
        signer: SignerCertificate,
        payload_signature: [u8; 64],
    ) -> Self {
        Self {
            version: TRAILER_VERSION,
            algorithm,
            signer,
            payload_signature,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TrailerError {
    #[error("artifact does not contain a Helios signature trailer")]
    MissingTrailer,
    #[error("artifact trailer footer is truncated")]
    TruncatedFooter,
    #[error("artifact trailer payload is truncated")]
    TruncatedTrailer,
    #[error("artifact trailer length overflowed usize")]
    LengthOverflow,
    #[error("artifact trailer version {0} is unsupported")]
    UnsupportedVersion(u8),
    #[error("artifact trailer failed to decode: {0}")]
    Decode(postcard::Error),
    #[error("artifact trailer failed to encode: {0}")]
    Encode(postcard::Error),
    #[error("artifact signer public key is invalid")]
    InvalidSignerKey,
    #[error("artifact issuer public key is invalid")]
    InvalidIssuerKey,
    #[error("artifact signer certificate signature is invalid")]
    InvalidCertificateSignature,
    #[error("artifact signer is not rooted in a trusted certificate")]
    UntrustedSigner,
    #[error("artifact payload signature is invalid")]
    InvalidPayloadSignature,
}

pub struct ParsedArtifact<'a> {
    payload: &'a [u8],
    trailer: SignatureTrailer,
}

impl<'a> ParsedArtifact<'a> {
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }

    pub const fn trailer(&self) -> &SignatureTrailer {
        &self.trailer
    }
}

/// Encodes `trailer` followed by its 4-byte little-endian length and
/// [`TRAILER_MAGIC`]. Appending these bytes to the payload yields the same
/// signed artifact [`append_signature_trailer`] produces, without copying the
/// payload on the caller's heap.
pub fn encode_signature_trailer(trailer: &SignatureTrailer) -> Result<Vec<u8>, TrailerError> {
    let encoded = postcard::to_allocvec(trailer).map_err(TrailerError::Encode)?;
    let encoded_len = u32::try_from(encoded.len()).map_err(|_| TrailerError::LengthOverflow)?;
    let mut bytes = Vec::with_capacity(encoded.len() + 12);
    bytes.extend_from_slice(&encoded);
    bytes.extend_from_slice(&encoded_len.to_le_bytes());
    bytes.extend_from_slice(TRAILER_MAGIC);
    Ok(bytes)
}

pub fn append_signature_trailer(
    payload: &[u8],
    trailer: &SignatureTrailer,
) -> Result<Vec<u8>, TrailerError> {
    let trailer_bytes = encode_signature_trailer(trailer)?;
    let mut bytes = Vec::with_capacity(payload.len() + trailer_bytes.len());
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(&trailer_bytes);
    Ok(bytes)
}

pub fn parse_signed_artifact(bytes: &[u8]) -> Result<ParsedArtifact<'_>, TrailerError> {
    const FOOTER_LEN: usize = 12;
    if bytes.len() < FOOTER_LEN {
        return Err(TrailerError::TruncatedFooter);
    }

    let footer = &bytes[bytes.len() - FOOTER_LEN..];
    if &footer[4..] != TRAILER_MAGIC {
        return Err(TrailerError::MissingTrailer);
    }

    let trailer_len_u32 = u32::from_le_bytes(
        footer[..4]
            .try_into()
            .unwrap_or_else(|_| panic!("footer trailer length slice must be 4 bytes")),
    );
    let trailer_len = usize::try_from(trailer_len_u32).map_err(|_| TrailerError::LengthOverflow)?;
    let trailer_end = bytes.len() - FOOTER_LEN;
    if trailer_len > trailer_end {
        return Err(TrailerError::TruncatedTrailer);
    }
    let trailer_start = trailer_end - trailer_len;
    let payload = &bytes[..trailer_start];
    let trailer_bytes = &bytes[trailer_start..trailer_end];
    let trailer: SignatureTrailer =
        postcard::from_bytes(trailer_bytes).map_err(TrailerError::Decode)?;
    if trailer.version != TRAILER_VERSION {
        return Err(TrailerError::UnsupportedVersion(trailer.version));
    }

    Ok(ParsedArtifact { payload, trailer })
}

pub fn strip_signature_trailer(bytes: &[u8]) -> Result<&[u8], TrailerError> {
    parse_signed_artifact(bytes).map(|artifact| artifact.payload())
}

fn build_signature_trailer(payload: &[u8], signing_key: &SigningKey) -> SignatureTrailer {
    let public_key = VerifyingKey::from(signing_key).to_bytes();
    SignatureTrailer::new(
        SignatureAlgorithm::Ed25519,
        SignerCertificate {
            public_key,
            issuer_public_key: public_key,
            issuer_signature: signing_key
                .sign(&certificate_message(&public_key))
                .to_bytes(),
        },
        signing_key.sign(payload).to_bytes(),
    )
}

/// Signs `payload` and returns only the encoded signature trailer and footer
/// bytes, allowing callers to stream `payload` directly followed by the
/// returned trailer without copying `payload`.
pub fn sign_payload_trailer_with_key(
    payload: &[u8],
    signing_key: &SigningKey,
) -> Result<Vec<u8>, TrailerError> {
    encode_signature_trailer(&build_signature_trailer(payload, signing_key))
}

pub fn sign_payload_with_key(
    payload: &[u8],
    signing_key: &SigningKey,
) -> Result<Vec<u8>, TrailerError> {
    append_signature_trailer(payload, &build_signature_trailer(payload, signing_key))
}

pub fn sign_payload_with_secret_key_bytes(
    payload: &[u8],
    secret_key: &[u8; 32],
) -> Result<Vec<u8>, TrailerError> {
    sign_payload_with_key(payload, &SigningKey::from_bytes(secret_key))
}

pub fn verify_signed_payload<'a>(
    bytes: &'a [u8],
    trusted_root_public_keys: &[[u8; 32]],
) -> Result<ParsedArtifact<'a>, TrailerError> {
    let parsed = parse_signed_artifact(bytes)?;
    let signer = parsed.trailer().signer;
    let signer_key =
        VerifyingKey::from_bytes(&signer.public_key).map_err(|_| TrailerError::InvalidSignerKey)?;
    let issuer_key = VerifyingKey::from_bytes(&signer.issuer_public_key)
        .map_err(|_| TrailerError::InvalidIssuerKey)?;
    let issuer_signature = Signature::from_bytes(&signer.issuer_signature);
    issuer_key
        .verify(&certificate_message(&signer.public_key), &issuer_signature)
        .map_err(|_| TrailerError::InvalidCertificateSignature)?;
    if !trusted_root_public_keys
        .iter()
        .any(|trusted| trusted == &signer.issuer_public_key)
    {
        return Err(TrailerError::UntrustedSigner);
    }
    let payload_signature = Signature::from_bytes(&parsed.trailer().payload_signature);
    signer_key
        .verify(parsed.payload(), &payload_signature)
        .map_err(|_| TrailerError::InvalidPayloadSignature)?;
    Ok(parsed)
}

pub fn certificate_message(public_key: &[u8; 32]) -> [u8; 48] {
    let mut bytes = [0_u8; 48];
    bytes[..16].copy_from_slice(b"helios-cert-v01:");
    bytes[16..].copy_from_slice(public_key);
    bytes
}

impl fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignatureAlgorithm::Ed25519 => f.write_str("ed25519"),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{
        CwasmCodeProtection, CwasmTarget, GUEST_STACK_LIMIT_OFFSET, cwasm_target_code_protection,
        cwasm_target_guest_stack_limit_offset, cwasm_target_isa_levels,
    };

    #[test]
    fn aarch64_targets_sign_return_addresses_and_others_do_not() {
        for target in [
            "aarch64-unknown-none",
            "aarch64-apple-darwin",
            "aarch64-unknown-linux-gnu",
        ] {
            assert_eq!(
                cwasm_target_code_protection(target),
                CwasmCodeProtection {
                    return_addresses_signed: true,
                    branch_targets_identified: true,
                },
                "{target}"
            );
        }
        for target in [
            "x86_64-helios-none",
            "x86_64-unknown-linux-gnu",
            "riscv64gc-unknown-none-elf",
        ] {
            assert_eq!(
                cwasm_target_code_protection(target),
                CwasmCodeProtection::NONE,
                "{target}"
            );
        }
    }

    /// Only the HINT-space signing flag is enabled: `has_pauth` would allow
    /// non-HINT instructions the kernel's feature probe does not answer for,
    /// and the B key is not the one the kernel enables. Every level of the
    /// target signs.
    #[test]
    fn aarch64_flags_sign_with_the_hint_forms_and_key_a_only() {
        let triple = "aarch64-unknown-none";
        for level in cwasm_target_isa_levels(triple).iter() {
            let flags: Vec<_> = CwasmTarget::new(triple, level.name())
                .expect("a defined level")
                .cranelift_flags()
                .collect();
            assert!(flags.contains(&"sign_return_address"), "{flags:?}");
            assert!(flags.contains(&"use_bti"), "{flags:?}");
            assert!(!flags.contains(&"has_pauth"), "{flags:?}");
            assert!(
                !flags.contains(&"sign_return_address_with_bkey"),
                "{flags:?}"
            );
            assert!(!flags.contains(&"sign_return_address_all"), "{flags:?}");
        }
    }

    #[test]
    fn no_protection_keeps_the_default_version_strategy() {
        assert_eq!(CwasmCodeProtection::NONE.module_version("48"), None);
        assert_eq!(
            CwasmCodeProtection {
                return_addresses_signed: true,
                branch_targets_identified: false,
            }
            .module_version("48")
            .as_deref(),
            Some("48+return-address-signing")
        );
        assert_eq!(
            CwasmCodeProtection {
                return_addresses_signed: true,
                branch_targets_identified: true,
            }
            .module_version("48")
            .as_deref(),
            Some("48+return-address-signing+bti")
        );
    }

    /// Every bare-metal kernel target reads the processor's word; a hosted
    /// target keeps the limit in the store.
    #[test]
    fn only_bare_metal_targets_read_the_processor_word() {
        for target in [
            "x86_64-helios-none",
            "aarch64-unknown-none",
            "riscv64gc-unknown-none-elf",
        ] {
            assert_eq!(
                cwasm_target_guest_stack_limit_offset(target),
                Some(GUEST_STACK_LIMIT_OFFSET),
                "{target}"
            );
        }
        for target in [
            "x86_64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "aarch64-unknown-linux-gnu",
        ] {
            assert_eq!(
                cwasm_target_guest_stack_limit_offset(target),
                None,
                "{target}"
            );
        }
    }

    #[test]
    fn trailer_only_signing_matches_full_signed_artifact() {
        use super::{
            SigningKey, VerifyingKey, sign_payload_trailer_with_key, sign_payload_with_key,
            verify_signed_payload,
        };
        let key = SigningKey::from_bytes(&[0x3c; 32]);
        let payload = b"compiled-wasm-artifact-payload";
        let full = sign_payload_with_key(payload, &key).expect("full sign");
        let trailer = sign_payload_trailer_with_key(payload, &key).expect("trailer sign");
        let mut streamed = Vec::with_capacity(payload.len() + trailer.len());
        streamed.extend_from_slice(payload);
        streamed.extend_from_slice(&trailer);
        assert_eq!(streamed, full);
        let parsed = verify_signed_payload(&streamed, &[VerifyingKey::from(&key).to_bytes()])
            .expect("verify");
        assert_eq!(parsed.payload(), payload);
    }
}
