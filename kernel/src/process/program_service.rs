use core::fmt::{self, Write};

use arrayvec::ArrayString;
use helios_hal::fs::FsError;
use helios_hal::native::NativeUnavailable;
use thiserror::Error;

use crate::{Setting, SettingUnit};

/// Operator setting for the maximum number of live component resource-table
/// entries per store (`process.max-component-handles`).
pub struct ComponentHandleLimitSetting;

impl ComponentHandleLimitSetting {
    /// Default per-store component resource-table entry limit.
    pub const DEFAULT_LIMIT: usize = 4096;
}

impl Setting for ComponentHandleLimitSetting {
    const NAME: &'static str = "process.max-component-handles";
    const DESCRIPTION: &'static str = "Maximum live component resource handles a store may hold.";
    const UNIT: SettingUnit = SettingUnit::Count;
    type Value = usize;
    const DEFAULT: usize = Self::DEFAULT_LIMIT;

    fn to_raw(value: usize) -> u64 {
        value as u64
    }

    fn from_raw(raw: u64) -> usize {
        usize::try_from(raw).unwrap_or(usize::MAX)
    }
}

/// Operator setting for the maximum combined stdout+stderr bytes buffered by
/// `helios:system/programs.exec` (`programs.max-buffered-exec-bytes`).
pub struct BufferedExecOutputLimitSetting;

impl BufferedExecOutputLimitSetting {
    /// Default combined stdout+stderr buffer limit for buffered `exec` (4 MiB).
    pub const DEFAULT_LIMIT: usize = 4 * 1024 * 1024;
}

impl Setting for BufferedExecOutputLimitSetting {
    const NAME: &'static str = "programs.max-buffered-exec-bytes";
    const DESCRIPTION: &'static str =
        "Maximum combined stdout and stderr bytes buffered by a single exec call.";
    const UNIT: SettingUnit = SettingUnit::Bytes;
    type Value = usize;
    const DEFAULT: usize = Self::DEFAULT_LIMIT;

    fn to_raw(value: usize) -> u64 {
        value as u64
    }

    fn from_raw(raw: u64) -> usize {
        usize::try_from(raw).unwrap_or(usize::MAX)
    }
}

/// Default upper bound on a raw WebAssembly input handed to the in-kernel
/// compiler (64 MiB), adjustable at runtime through [`CompilerMaxInputBytesSetting`].
pub const DEFAULT_COMPILER_MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;

/// Machine-wide limit on the raw WebAssembly input accepted by the in-kernel
/// compiler (`programs.aot` and raw-wasm `exec`/`spawn`).
pub struct CompilerMaxInputBytesSetting;

impl Setting for CompilerMaxInputBytesSetting {
    const NAME: &'static str = "compiler.max-input-bytes";
    const DESCRIPTION: &'static str =
        "Largest raw WebAssembly input accepted by the in-kernel compiler.";
    const UNIT: SettingUnit = SettingUnit::Bytes;
    type Value = u64;
    const DEFAULT: u64 = DEFAULT_COMPILER_MAX_INPUT_BYTES;

    fn to_raw(value: u64) -> u64 {
        value
    }

    fn from_raw(raw: u64) -> u64 {
        raw
    }
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum ProgramExecErrorKind {
    #[error("the program artifact is invalid")]
    InvalidBinary,
    #[error("the program artifact exports no supported entry point")]
    MissingEntry,
    #[error("the program artifact imports unsupported host functions")]
    UnsupportedImport,
    #[error("the program artifact signature is invalid or untrusted")]
    InvalidSignature,
    #[error("the requested program path is invalid")]
    InvalidPath,
    #[error("the requested operation is not allowed by process authority")]
    PermissionDenied,
    #[error("the requested AOT hint is unsupported, or invalid for this input")]
    InvalidHint,
    #[error("the program exhausted its memory budget")]
    OutOfMemory,
    #[error("program exec is unavailable on this platform")]
    Unavailable,
    #[error("the kernel rejected the program for an internal reason")]
    Internal,
    #[error("the program file does not exist")]
    NotFound,
    #[error("reading the program file failed with an I/O error")]
    Io,
}

impl ProgramExecErrorKind {
    /// Every kind, in one order — the launch timeline's `error_kind`
    /// slot stores the index into it.
    pub(crate) const ALL: [Self; 12] = [
        Self::InvalidBinary,
        Self::MissingEntry,
        Self::UnsupportedImport,
        Self::InvalidSignature,
        Self::InvalidPath,
        Self::PermissionDenied,
        Self::InvalidHint,
        Self::OutOfMemory,
        Self::Unavailable,
        Self::Internal,
        Self::NotFound,
        Self::Io,
    ];

    /// The `error_kind` name the launch-phase line prints.
    pub(crate) fn field_name(self) -> &'static str {
        match self {
            Self::InvalidBinary => "invalid-binary",
            Self::MissingEntry => "missing-entry",
            Self::UnsupportedImport => "unsupported-import",
            Self::InvalidSignature => "invalid-signature",
            Self::InvalidPath => "invalid-path",
            Self::PermissionDenied => "permission-denied",
            Self::InvalidHint => "invalid-hint",
            Self::OutOfMemory => "out-of-memory",
            Self::Unavailable => "unavailable",
            Self::Internal => "internal",
            Self::NotFound => "not-found",
            Self::Io => "io",
        }
    }

    /// The index this kind's name is stored under in a
    /// [`crate::exec::phases::LaunchTimeline`] — its literal position in
    /// [`Self::ALL`], pinned by the round-trip test beside it.
    pub(crate) fn index(self) -> usize {
        match self {
            Self::InvalidBinary => 0,
            Self::MissingEntry => 1,
            Self::UnsupportedImport => 2,
            Self::InvalidSignature => 3,
            Self::InvalidPath => 4,
            Self::PermissionDenied => 5,
            Self::InvalidHint => 6,
            Self::OutOfMemory => 7,
            Self::Unavailable => 8,
            Self::Internal => 9,
            Self::NotFound => 10,
            Self::Io => 11,
        }
    }
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error(
    "program memory request of {requested_bytes} bytes exceeds its memory budget: available={available_bytes} of {pool_bytes} reserved={reserved_bytes}"
)]
pub struct ProgramOutOfMemory {
    pub requested_bytes: usize,
    pub available_bytes: usize,
    /// Everything the pool the request was made against holds, free or
    /// not.
    ///
    /// Without it `available` cannot be read: a refusal with little
    /// available is a pool that is genuinely full, while a refusal with
    /// most of a large pool available is a pool that cannot produce one
    /// run that big, which is a different problem with a different fix.
    pub pool_bytes: usize,
    pub reserved_bytes: usize,
}

/// How much of a runtime message travels with a [`ProgramExecError`].
///
/// Long enough for a wasmtime error's own sentence, short enough that every
/// program error stays a stack value in a kernel that does not allocate on
/// failure paths — and small enough that `ProgramExecError` still fits the
/// budget asserted below, since the error travels by value through every
/// `Result` on the program path.
const RUNTIME_MESSAGE_CAPACITY: usize = 104;

/// What the runtime itself said about a failure the kernel has no name for.
///
/// [`ProgramExecErrorDetail`] names every failure the kernel recognises;
/// `RuntimeFailure` is by construction the one it does not. Dropping the
/// runtime's own message there leaves a caller — the inspector, a guest
/// program, a CI log — with `runtime operation failed` and nothing to act on,
/// so the message travels with the error instead.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuntimeMessage(ArrayString<RUNTIME_MESSAGE_CAPACITY>);

impl RuntimeMessage {
    /// Records `message`'s alternate display, which carries Wasmtime's cause
    /// chain, truncated at [`RUNTIME_MESSAGE_CAPACITY`].
    pub fn of(message: impl fmt::Display) -> Self {
        let mut text = Truncating(ArrayString::new());
        // `Truncating` never fails, so the message is recorded in full or cut
        // at capacity; neither outcome is an error worth propagating out of a
        // diagnostic.
        let _ = write!(text, "{message:#}");
        Self(text.0)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RuntimeMessage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A `fmt::Write` sink that stops at its capacity instead of failing, so a
/// diagnostic longer than the buffer is shortened rather than lost.
struct Truncating(ArrayString<RUNTIME_MESSAGE_CAPACITY>);

impl fmt::Write for Truncating {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for character in text.chars() {
            if self.0.try_push(character).is_err() {
                return Ok(());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum ProgramExecErrorDetail {
    #[error("child exit channel closed before completion")]
    ChildExitChannelDropped,
    #[error("child exit result was already consumed")]
    ChildExitAlreadyConsumed,
    #[error("the child program trapped")]
    ChildTrapped,
    #[error("the child program was killed")]
    ChildKilled,
    #[error("compile hint is not allowed for precompiled artifacts")]
    HintNotAllowedForPrecompiledArtifact,
    #[error("the fast AOT hint is not supported")]
    UnsupportedAotHint,
    #[error("artifact payload is missing")]
    MissingArtifactPayload,
    #[error("artifact is not executable by the selected runtime")]
    InvalidRuntimeArtifact,
    #[error("program entry point is missing or has an invalid type")]
    InvalidEntryPoint,
    #[error("program imports an unsupported host function")]
    UnsupportedImport,
    #[error("program path is invalid")]
    InvalidProgramPath,
    #[error("program path is not valid UTF-8")]
    InvalidProgramPathEncoding,
    #[error("program source is not granted by process authority")]
    ProgramSourceNotGranted,
    #[error("program artifact destination is not granted by process authority")]
    ProgramArtifactDestinationNotGranted,
    #[error("process authority rejected the requested grant")]
    ProcessAuthorityDenied,
    #[error("filesystem operation failed")]
    FilesystemOperationFailed,
    #[error("program file could not be read: {0}")]
    ProgramSourceUnreadable(FsError),
    #[error("host filesystem service is unavailable")]
    HostFilesystemUnavailable,
    #[error("artifact signature verification failed")]
    ArtifactSignatureInvalid,
    #[error("artifact profile is unsupported")]
    ArtifactProfileInvalid,
    #[error("runtime operation failed: {0}")]
    RuntimeFailure(RuntimeMessage),
    #[error("program image replacement is not available for this runtime")]
    ImageReplacementUnavailable,
    #[error("program stack restoration is not available for this runtime")]
    StackRestoreUnavailable,
    #[error("program unwind export is missing or has an invalid type")]
    UnwindExportInvalid,
    #[error("program stack snapshot does not exist")]
    StackSnapshotMissing,
    #[error("program stack bounds are invalid")]
    StackBoundsInvalid,
    #[error("host operation failed")]
    HostOperationFailed,
    #[error("compiler plugin is unavailable")]
    CompilerUnavailable,
    #[error("compiler plugin artifact has the wrong shape")]
    CompilerPluginInvalid,
    #[error("compiler plugin memory contract is invalid")]
    CompilerMemoryContractInvalid,
    #[error("imported shared memory contract is invalid")]
    ImportedSharedMemoryContractInvalid,
    #[error("imported shared memory exceeds the user-memory budget")]
    ImportedSharedMemoryBudgetExceeded,
    #[error("compiler plugin ABI version mismatch")]
    CompilerAbiMismatch,
    #[error("compiler plugin sent an unknown ABI value: {0}")]
    CompilerAbiValueInvalid(helios_compiler_abi::UnknownDiscriminant),
    #[error("compiler plugin buffers were not all returned after a compile")]
    CompilerBuffersOutstanding,
    #[error("compiler plugin rejected the input")]
    CompilerRejectedInput,
    #[error("compiler input of {bytes} bytes exceeds compiler.max-input-bytes ({limit})")]
    CompilerInputTooLarge { bytes: u64, limit: u64 },
    #[error("compiler buffer length overflows the 32-bit plugin ABI")]
    CompilerAbiLengthOverflow,
    #[error("compiler plugin allocation failed")]
    CompilerAllocationFailed,
    #[error("compiler plugin thread pointer overflowed")]
    CompilerThreadPointerOverflow,
    #[error("the compile session ended without a result")]
    CompileSessionEnded,
    #[error("guest memory access overflowed")]
    GuestMemoryAccessOverflow,
    #[error("guest memory access is out of bounds")]
    GuestMemoryAccessOutOfBounds,
    #[error("guest memory value has an invalid type")]
    GuestMemoryTypeMismatch,
    #[error("the executor has no task capacity left for another instance")]
    ExecutorTaskCapacityExhausted,
    #[error("buffered child output exceeded the configured limit")]
    OutputLimitExceeded,
    #[error("internal invariant was violated")]
    InternalInvariant,
    #[error("{0}")]
    ComponentStdioUnbindable(ComponentStdioRefusal),
    #[error("{0}")]
    NativeExecutionUnavailable(NativeUnavailable),
    #[error("no Linux ABI is decoded for this platform's instruction set")]
    LinuxAbiUnsupported,
    #[error("the Linux executable is not an ELF image this kernel loads: {0}")]
    LinuxImageInvalid(LinuxImageRefusal),
    #[error("user memory for a native process is exhausted")]
    NativeMemoryExhausted,
    #[error("the Linux subsystem is not enabled in this kernel")]
    LinuxSubsystemUnavailable,
    #[error("{0}")]
    ContainerRefused(RuntimeMessage),
}

/// Why a Linux executable was refused before any of it was mapped.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum LinuxImageRefusal {
    #[error("it is not a well-formed ELF file")]
    Malformed,
    #[error("it is not a little-endian ET_EXEC or ET_DYN image for this architecture")]
    Unsupported,
    #[error("its interpreter segment or interpreter image is invalid")]
    Interpreter,
    #[error("a load segment's range, alignment or permissions are invalid")]
    Segment,
    #[error("its entry point is not in executable file-backed bytes")]
    Entry,
}

/// A standard descriptor a launching process hands to a component
/// program that the component's stdin, stdout or stderr cannot carry.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("descriptor {fd} is {held}, which a component's standard stream cannot carry")]
pub struct ComponentStdioRefusal {
    pub fd: u8,
    pub held: UnbindableStdio,
}

/// What an unbindable standard descriptor holds.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum UnbindableStdio {
    #[error("a special file")]
    SpecialFile,
    #[error("a directory")]
    Directory,
    #[error("a socket")]
    Socket,
    #[error("an event descriptor")]
    Event,
    #[error("an epoll descriptor")]
    Epoll,
    #[error("a stream open in the other direction")]
    WrongDirection,
    #[error("an input stream holding bytes already read from it")]
    ReadAhead,
}

impl ProgramExecErrorDetail {
    pub fn as_str(&self) -> &str {
        match self {
            Self::ChildExitChannelDropped => "child exit channel closed before completion",
            Self::ChildExitAlreadyConsumed => "child exit result was already consumed",
            Self::ChildTrapped => "the child program trapped",
            Self::ChildKilled => "the child program was killed",
            Self::HintNotAllowedForPrecompiledArtifact => {
                "compile hint is not allowed for precompiled artifacts"
            }
            Self::UnsupportedAotHint => "the fast AOT hint is not supported",
            Self::MissingArtifactPayload => "artifact payload is missing",
            Self::InvalidRuntimeArtifact => "artifact is not executable by the selected runtime",
            Self::InvalidEntryPoint => "program entry point is missing or has an invalid type",
            Self::UnsupportedImport => "program imports an unsupported host function",
            Self::InvalidProgramPath => "program path is invalid",
            Self::InvalidProgramPathEncoding => "program path is not valid UTF-8",
            Self::ProgramSourceNotGranted => "program source is not granted by process authority",
            Self::ProgramArtifactDestinationNotGranted => {
                "program artifact destination is not granted by process authority"
            }
            Self::ProcessAuthorityDenied => "process authority rejected the requested grant",
            // The filesystem error is in the error's `Display` and the
            // kernel log; `as_str` has no storage to format it into.
            Self::FilesystemOperationFailed => "filesystem operation failed",
            // The filesystem error is in the error's `Display` and the
            // kernel log; `as_str` has no storage to format it into.
            Self::ProgramSourceUnreadable(_) => "program file could not be read",
            Self::HostFilesystemUnavailable => "host filesystem service is unavailable",
            Self::ArtifactSignatureInvalid => "artifact signature verification failed",
            Self::ArtifactProfileInvalid => "artifact profile is unsupported",
            Self::RuntimeFailure(message) => message.as_str(),
            Self::ImageReplacementUnavailable => {
                "program image replacement is not available for this runtime"
            }
            Self::StackRestoreUnavailable => {
                "program stack restoration is not available for this runtime"
            }
            Self::UnwindExportInvalid => "program unwind export is missing or has an invalid type",
            Self::StackSnapshotMissing => "program stack snapshot does not exist",
            Self::StackBoundsInvalid => "program stack bounds are invalid",
            Self::HostOperationFailed => "host operation failed",
            Self::CompilerUnavailable => "compiler plugin is unavailable",
            Self::CompilerPluginInvalid => "compiler plugin artifact has the wrong shape",
            Self::CompilerMemoryContractInvalid => "compiler plugin memory contract is invalid",
            Self::ImportedSharedMemoryContractInvalid => {
                "imported shared memory contract is invalid"
            }
            Self::ImportedSharedMemoryBudgetExceeded => {
                "imported shared memory exceeds the user-memory budget"
            }
            Self::CompilerAbiMismatch => "compiler plugin ABI version mismatch",
            // The field and value are in the error's `Display` and the
            // kernel log; `as_str` has no storage to format them into.
            Self::CompilerAbiValueInvalid(_) => "compiler plugin sent an unknown ABI value",
            Self::CompilerBuffersOutstanding => {
                "compiler plugin buffers were not all returned after a compile"
            }
            Self::CompilerRejectedInput => "compiler plugin rejected the input",
            // The lengths are in the error's `Display`; `as_str` has no
            // storage to format them into.
            Self::CompilerInputTooLarge { .. } => "compiler input exceeds compiler.max-input-bytes",
            Self::CompilerAbiLengthOverflow => {
                "compiler buffer length overflows the 32-bit plugin ABI"
            }
            Self::CompilerAllocationFailed => "compiler plugin allocation failed",
            Self::CompilerThreadPointerOverflow => "compiler plugin thread pointer overflowed",
            Self::CompileSessionEnded => "the compile session ended without a result",
            Self::GuestMemoryAccessOverflow => "guest memory access overflowed",
            Self::GuestMemoryAccessOutOfBounds => "guest memory access is out of bounds",
            Self::GuestMemoryTypeMismatch => "guest memory value has an invalid type",
            Self::ExecutorTaskCapacityExhausted => {
                "the executor has no task capacity left for another instance"
            }
            Self::OutputLimitExceeded => "buffered child output exceeded the configured limit",
            Self::InternalInvariant => "internal invariant was violated",
            // The descriptor and what it holds are in the error's
            // `Display`; `as_str` has no storage to format them into.
            Self::ComponentStdioUnbindable(_) => {
                "a standard descriptor cannot be a component's standard stream"
            }
            // What is missing is in the error's `Display`; `as_str` has no
            // storage to format it into.
            Self::NativeExecutionUnavailable(_) => "native user execution is unavailable",
            Self::LinuxAbiUnsupported => {
                "no Linux ABI is decoded for this platform's instruction set"
            }
            // The refusal is in the error's `Display`; `as_str` has no
            // storage to format it into.
            Self::LinuxImageInvalid(_) => {
                "the Linux executable is not an ELF image this kernel loads"
            }
            Self::NativeMemoryExhausted => "user memory for a native process is exhausted",
            Self::LinuxSubsystemUnavailable => "the Linux subsystem is not enabled in this kernel",
            Self::ContainerRefused(message) => message.as_str(),
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("{kind}: {detail}")]
pub struct ProgramExecError {
    pub kind: ProgramExecErrorKind,
    pub detail: ProgramExecErrorDetail,
}

impl ProgramExecError {
    /// The error a failed read of a program file becomes.
    ///
    /// Every [`FsError`] is named: a missing file is
    /// [`ProgramExecErrorKind::NotFound`] and a failing device
    /// [`ProgramExecErrorKind::Io`], so a guest reads `ENOENT` and `EIO`
    /// where each happened, and the filesystem's own error travels in the
    /// detail. The one refusal a read itself makes,
    /// [`FsError::NotPermitted`] for a symbolic link that leads out of the
    /// directory whose grant admitted the load, is process authority
    /// refusing the path and stays
    /// [`ProgramExecErrorDetail::ProgramSourceNotGranted`].
    pub(crate) fn from_source_read_error(error: FsError) -> Self {
        // Not a kernel fault: a `PATH` search misses on most candidates.
        tracing::debug!(?error, "program file read failed during exec");
        let kind = match error {
            FsError::NotPermitted => {
                return Self {
                    kind: ProgramExecErrorKind::PermissionDenied,
                    detail: ProgramExecErrorDetail::ProgramSourceNotGranted,
                };
            }
            FsError::Access => ProgramExecErrorKind::PermissionDenied,
            FsError::NoEntry | FsError::Stale => ProgramExecErrorKind::NotFound,
            FsError::OutOfMemory => ProgramExecErrorKind::OutOfMemory,
            FsError::Io
            | FsError::NoSpace
            | FsError::Quota
            | FsError::FileTooLarge
            | FsError::Pipe
            | FsError::Interrupted
            | FsError::NotRecoverable => ProgramExecErrorKind::Io,
            FsError::NotDirectory
            | FsError::IsDirectory
            | FsError::ReadOnly
            | FsError::Exists
            | FsError::IllegalByteSequence
            | FsError::Invalid
            | FsError::Overflow => ProgramExecErrorKind::InvalidPath,
            FsError::NotEmpty
            | FsError::CrossDevice
            | FsError::Busy
            | FsError::TextFileBusy
            | FsError::Loop
            | FsError::NameTooLong
            | FsError::Unsupported
            | FsError::Already
            | FsError::BadDescriptor
            | FsError::Deadlock
            | FsError::InProgress
            | FsError::TooManyLinks
            | FsError::MessageSize
            | FsError::NoDevice
            | FsError::NoLock
            | FsError::NoTty
            | FsError::NoSuchDevice
            | FsError::InvalidSeek => ProgramExecErrorKind::Internal,
        };
        Self {
            kind,
            detail: ProgramExecErrorDetail::ProgramSourceUnreadable(error),
        }
    }
}

/// Every fallible program operation returns this by value, so its size is a
/// property of the whole program path rather than of this type alone. Clippy's
/// `result_large_err` default flags any `Err` variant of 128 bytes or more, so
/// the struct must stay strictly under 128 bytes, and
/// [`RUNTIME_MESSAGE_CAPACITY`] is what has to give if it grows.
const _: () = assert!(
    size_of::<ProgramExecError>() < 128,
    "ProgramExecError outgrew the budget an Err variant is allowed to carry"
);

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    /// The evidence gap #62 ran into: `RuntimeFailure` is the detail for
    /// failures the kernel has no name for, so the runtime's own sentence is
    /// the only account of them and has to survive the trip to the host.
    #[test]
    fn a_runtime_failure_carries_what_the_runtime_said() {
        let error = ProgramExecError {
            kind: ProgramExecErrorKind::Internal,
            detail: ProgramExecErrorDetail::RuntimeFailure(RuntimeMessage::of(
                "memory index 0 out of bounds",
            )),
        };

        assert_eq!(
            error.detail.as_str(),
            "memory index 0 out of bounds",
            "the host reads `detail.as_str()` verbatim onto the wire"
        );
        assert_eq!(
            error.to_string(),
            "the kernel rejected the program for an internal reason: \
             runtime operation failed: memory index 0 out of bounds"
        );
    }

    #[test]
    fn a_message_longer_than_the_buffer_is_shortened_rather_than_lost() {
        let long = "x".repeat(RUNTIME_MESSAGE_CAPACITY * 2);
        let message = RuntimeMessage::of(&long);

        assert_eq!(message.as_str().len(), RUNTIME_MESSAGE_CAPACITY);
        assert!(long.starts_with(message.as_str()));
    }

    #[test]
    fn a_detail_the_kernel_names_still_reads_as_its_own_sentence() {
        assert_eq!(
            ProgramExecErrorDetail::ImportedSharedMemoryBudgetExceeded.as_str(),
            "imported shared memory exceeds the user-memory budget"
        );
    }

    /// `index()` is a literal the compiler forces listed for every
    /// variant; the round trip pins that the literal is the kind's
    /// actual position in `ALL`, so `ALL`'s order is load-bearing and
    /// a reorder fails here, not in a diagnostic field's silence.
    #[test]
    fn every_kind_index_round_trips_through_all() {
        for (i, kind) in ProgramExecErrorKind::ALL.iter().enumerate() {
            assert_eq!(kind.index(), i, "{kind:?}'s index is not its position");
            assert_eq!(
                ProgramExecErrorKind::ALL[kind.index()],
                *kind,
                "{kind:?} is not stored at its index"
            );
        }
    }
}
